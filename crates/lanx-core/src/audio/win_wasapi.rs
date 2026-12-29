use super::mixer::AudioMixer;
#[cfg(any(not(windows), test))]
use std::sync::Arc;

#[derive(Clone, Default)]
pub(super) struct Status {
    pub active: bool,
    pub name: Option<String>,
    pub error: Option<String>,
}

#[cfg(any(not(windows), test))]
#[derive(Default)]
pub(super) struct Playback;

#[cfg(any(not(windows), test))]
impl Playback {
    pub fn set_running(&self, _: bool, _: &Arc<AudioMixer>) {}
    pub fn status(&self) -> Status {
        Status::default()
    }
}

#[cfg(all(windows, not(test)))]
pub(super) use windows::Playback;

#[cfg(all(windows, not(test)))]
mod windows {
    use std::ffi::c_void;
    use std::ptr::{null, null_mut};
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::thread::{self, JoinHandle};
    use std::time::{Duration, Instant};
    use windows_sys::core::GUID;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject};

    use super::{AudioMixer, Status};

    const ENUMERATOR: GUID = GUID::from_u128(0xbcde0395_e52f_467c_8e3d_c4579291692e);
    const IID_ENUMERATOR: GUID = GUID::from_u128(0xa95664d2_9614_4f35_a746_de8db63617e6);
    const IID_CLIENT: GUID = GUID::from_u128(0x1cb9ad4c_dbfa_4c32_b178_c2f568a703b2);
    const IID_RENDER: GUID = GUID::from_u128(0xf294acfc_3146_4483_a7bf_addca7c260e2);
    const IEEE_FLOAT: GUID = GUID::from_u128(0x00000003_0000_0010_8000_00aa00389b71);
    const CLSCTX_ALL: u32 = 23;
    const EVENT_CALLBACK: u32 = 0x0004_0000;
    const AUTOCONVERT_PCM: u32 = 0x8000_0000;
    const SRC_DEFAULT_QUALITY: u32 = 0x0800_0000;
    const POLL: Duration = Duration::from_millis(500);

    type Ptr = *mut c_void;
    type Hr = i32;

    #[link(name = "ole32")]
    extern "system" {
        fn CoInitializeEx(reserved: Ptr, flags: u32) -> Hr;
        fn CoCreateInstance(
            class: *const GUID,
            outer: Ptr,
            context: u32,
            iid: *const GUID,
            out: *mut Ptr,
        ) -> Hr;
        fn CoTaskMemFree(memory: Ptr);
        fn CoUninitialize();
        fn PropVariantClear(value: *mut PropVariant) -> Hr;
    }

    // Only entries up to the last method we call. Each unused entry is one pointer.
    #[repr(C)]
    struct IUnknown {
        query_and_add_ref: [usize; 2],
        release: unsafe extern "system" fn(Ptr) -> u32,
    }
    #[repr(C)]
    struct IMMDeviceEnumerator {
        base: IUnknown,
        enumerate: usize,
        default_endpoint: unsafe extern "system" fn(Ptr, i32, i32, *mut Ptr) -> Hr,
    }
    #[repr(C)]
    struct IMMDevice {
        base: IUnknown,
        activate: unsafe extern "system" fn(Ptr, *const GUID, u32, Ptr, *mut Ptr) -> Hr,
        properties: unsafe extern "system" fn(Ptr, u32, *mut Ptr) -> Hr,
        id: unsafe extern "system" fn(Ptr, *mut *mut u16) -> Hr,
    }
    #[repr(C)]
    struct IPropertyStore {
        base: IUnknown,
        count_and_get_at: [usize; 2],
        value: unsafe extern "system" fn(Ptr, *const PropertyKey, *mut PropVariant) -> Hr,
    }
    #[repr(C)]
    struct PropertyKey {
        fmt: GUID,
        pid: u32,
    }
    #[repr(C)]
    struct PropVariant {
        vt: u16,
        reserved: [u16; 3],
        value: [usize; 2],
    }
    #[repr(C)]
    struct IAudioClient {
        base: IUnknown,
        initialize:
            unsafe extern "system" fn(Ptr, i32, u32, i64, i64, *const Format, *const GUID) -> Hr,
        size: unsafe extern "system" fn(Ptr, *mut u32) -> Hr,
        latency: usize,
        padding: unsafe extern "system" fn(Ptr, *mut u32) -> Hr,
        format_mix_period: [usize; 3],
        start: unsafe extern "system" fn(Ptr) -> Hr,
        stop: unsafe extern "system" fn(Ptr) -> Hr,
        reset: usize,
        set_event: unsafe extern "system" fn(Ptr, HANDLE) -> Hr,
        service: unsafe extern "system" fn(Ptr, *const GUID, *mut Ptr) -> Hr,
    }
    #[repr(C)]
    struct IAudioRenderClient {
        base: IUnknown,
        get: unsafe extern "system" fn(Ptr, u32, *mut *mut f32) -> Hr,
        release: unsafe extern "system" fn(Ptr, u32, u32) -> Hr,
    }

    // WAVEFORMATEXTENSIBLE, including the 18-byte WAVEFORMATEX prefix.
    #[repr(C)]
    struct Format {
        tag: u16,
        channels: u16,
        hz: u32,
        bytes_per_sec: u32,
        align: u16,
        bits: u16,
        extra: u16,
        valid_bits: u16,
        channel_mask: u32,
        subtype: GUID,
    }
    const _: () = assert!(std::mem::size_of::<Format>() == 40);

    fn check(hr: Hr) -> Result<(), String> {
        if hr < 0 {
            Err(format!("WASAPI 0x{hr:08X}"))
        } else {
            Ok(())
        }
    }

    // COM pointers never leave the renderer's apartment.
    struct Com<T>(*mut *const T);
    impl<T> Com<T> {
        unsafe fn get(make: impl FnOnce(*mut Ptr) -> Hr) -> Result<Self, String> {
            let mut p = null_mut();
            check(make(&mut p))?;
            if p.is_null() {
                return Err("WASAPI 返回空接口".into());
            }
            Ok(Self(p.cast()))
        }
        fn ptr(&self) -> Ptr {
            self.0.cast()
        }
        fn v(&self) -> &T {
            unsafe { &**self.0 }
        }
    }
    impl<T> Drop for Com<T> {
        fn drop(&mut self) {
            unsafe {
                ((&**self.0.cast::<*const IUnknown>()).release)(self.ptr());
            }
        }
    }

    struct Event(HANDLE);
    impl Drop for Event {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    unsafe fn wide(ptr: *const u16) -> String {
        let mut len = 0;
        while *ptr.add(len) != 0 {
            len += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(ptr, len))
    }

    unsafe fn endpoint(en: &Com<IMMDeviceEnumerator>) -> Result<(Com<IMMDevice>, String), String> {
        let device = Com::<IMMDevice>::get(|p| (en.v().default_endpoint)(en.ptr(), 0, 0, p))?;
        let mut ptr = null_mut();
        check((device.v().id)(device.ptr(), &mut ptr))?;
        let id = wide(ptr);
        CoTaskMemFree(ptr.cast());
        Ok((device, id))
    }

    unsafe fn friendly_name(device: &Com<IMMDevice>) -> Option<String> {
        let store =
            Com::<IPropertyStore>::get(|p| (device.v().properties)(device.ptr(), 0, p)).ok()?;
        let key = PropertyKey {
            fmt: GUID::from_u128(0xa45c254e_df1c_4efd_8020_67d146a850e0),
            pid: 14,
        };
        let mut value: PropVariant = std::mem::zeroed();
        let hr = (store.v().value)(store.ptr(), &key, &mut value);
        let result = (hr >= 0 && value.vt == 31 && value.value[0] != 0)
            .then(|| wide(value.value[0] as *const u16));
        PropVariantClear(&mut value);
        result
    }

    unsafe fn render(
        mixer: &AudioMixer,
        status: &Mutex<Status>,
        stop: &AtomicBool,
    ) -> Result<(), String> {
        let en = Com::<IMMDeviceEnumerator>::get(|p| {
            CoCreateInstance(&ENUMERATOR, null_mut(), CLSCTX_ALL, &IID_ENUMERATOR, p)
        })?;
        let (device, id) = endpoint(&en)?;
        let event = Event(CreateEventW(null(), 0, 0, null()));
        if event.0.is_null() {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let client = Com::<IAudioClient>::get(|p| {
            (device.v().activate)(device.ptr(), &IID_CLIENT, CLSCTX_ALL, null_mut(), p)
        })?;
        let format = Format {
            tag: 0xfffe,
            channels: 2,
            hz: 48_000,
            bytes_per_sec: 384_000,
            align: 8,
            bits: 32,
            extra: 22,
            valid_bits: 32,
            channel_mask: 3,
            subtype: IEEE_FLOAT,
        };
        let p = client.ptr();
        check((client.v().initialize)(
            p,
            0,
            EVENT_CALLBACK | AUTOCONVERT_PCM | SRC_DEFAULT_QUALITY,
            200_000,
            0,
            &format,
            null(),
        ))?;
        check((client.v().set_event)(p, event.0))?;
        let mut capacity = 0;
        check((client.v().size)(p, &mut capacity))?;
        let output =
            Com::<IAudioRenderClient>::get(|out| (client.v().service)(p, &IID_RENDER, out))?;
        let fill = || -> Result<(), String> {
            let mut padding = 0;
            check((client.v().padding)(p, &mut padding))?;
            let count = capacity.saturating_sub(padding);
            if count != 0 {
                let mut data = null_mut();
                check((output.v().get)(output.ptr(), count, &mut data))?;
                mixer.mix_into(std::slice::from_raw_parts_mut(data, count as usize * 2));
                check((output.v().release)(output.ptr(), count, 0))?;
            }
            Ok(())
        };
        fill()?;
        check((client.v().start)(p))?;
        *status.lock().expect("playback") = Status {
            active: true,
            name: Some(friendly_name(&device).unwrap_or_else(|| id.clone())),
            error: None,
        };
        let mut checked = Instant::now();
        let mut rendered = checked;
        while !stop.load(Ordering::Acquire) {
            match WaitForSingleObject(event.0, 100) {
                WAIT_OBJECT_0 => {
                    fill()?;
                    rendered = Instant::now();
                }
                WAIT_TIMEOUT if rendered.elapsed() < Duration::from_secs(2) => {}
                _ => return Err("WASAPI 播放设备无响应".into()),
            }
            if checked.elapsed() >= POLL {
                if endpoint(&en)?.1 != id {
                    break;
                }
                checked = Instant::now();
            }
        }
        (client.v().stop)(p);
        Ok(())
    }

    struct Worker {
        stop: Arc<AtomicBool>,
        thread: Option<JoinHandle<()>>,
    }
    impl Drop for Worker {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Release);
            if let Some(thread) = self.thread.take() {
                thread.thread().unpark();
                let _ = thread.join();
            }
        }
    }

    #[derive(Default)]
    pub(in crate::engine::audio) struct Playback {
        worker: Mutex<Option<Worker>>,
        status: Arc<Mutex<Status>>,
    }

    impl Playback {
        pub fn status(&self) -> Status {
            self.status.lock().expect("playback").clone()
        }

        pub fn set_running(&self, enabled: bool, mixer: &Arc<AudioMixer>) {
            let mut worker = self.worker.lock().expect("renderer");
            if !enabled {
                worker.take();
                *self.status.lock().expect("playback") = Status::default();
                return;
            }
            if worker
                .as_ref()
                .is_some_and(|w| w.thread.as_ref().is_some_and(|t| !t.is_finished()))
            {
                return;
            }
            let stop = Arc::new(AtomicBool::new(false));
            let stopped = stop.clone();
            let status = self.status.clone();
            let mixer = mixer.clone();
            let thread = thread::Builder::new()
                .name("lanx-wasapi".into())
                .spawn(move || unsafe {
                    if let Err(error) = check(CoInitializeEx(null_mut(), 0)) {
                        status.lock().expect("playback").error = Some(error);
                        return;
                    }
                    while !stopped.load(Ordering::Acquire) {
                        // Recreate the enumerator and client on any failure, including
                        // DEVICE_INVALIDATED and SERVICE_NOT_RUNNING.
                        if let Err(error) = render(&mixer, &status, &stopped) {
                            *status.lock().expect("playback") = Status {
                                error: Some(error),
                                ..Default::default()
                            };
                            thread::park_timeout(POLL);
                        }
                    }
                    CoUninitialize();
                });
            match thread {
                Ok(thread) => {
                    *worker = Some(Worker {
                        stop,
                        thread: Some(thread),
                    })
                }
                Err(err) => self.status.lock().expect("playback").error = Some(err.to_string()),
            }
        }
    }
}
