#import <Foundation/Foundation.h>
#import <CoreAudio/CoreAudio.h>
#import <CoreAudio/AudioHardwareTapping.h>
#import <CoreAudio/CATapDescription.h>
#import <AudioToolbox/AudioToolbox.h>
#include <math.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

// The daemon is also shipped as a standalone Mach-O executable without an app bundle.
__attribute__((used, section("__TEXT,__info_plist")))
static const char usage[] =
    "<?xml version=\"1.0\" encoding=\"UTF-8\"?>"
    "<plist version=\"1.0\"><dict><key>NSAudioCaptureUsageDescription</key>"
    "<string>LANX 将本机系统音频发送到已连接的混音设备。</string></dict></plist>";

typedef void (*LanxAudioFrameCallback)(void *ctx, const int16_t *samples, size_t frame_count);
enum { RingSize = 16384, Chunk = 240 };

typedef struct {
    AudioObjectID tap;
    AudioDeviceID device;
    AudioDeviceIOProcID proc;
    void *description;
    AudioStreamBasicDescription format;
    LanxAudioFrameCallback callback;
    void *ctx;
    pthread_t consumer;
    bool spawned;
    _Atomic bool stopping;
    _Atomic uint32_t writePos;
    _Atomic uint32_t readPos;
    float samples[RingSize][2];
} Tap;

static AudioObjectPropertyAddress property(AudioObjectPropertySelector selector) {
    return (AudioObjectPropertyAddress){selector, kAudioObjectPropertyScopeGlobal,
                                       kAudioObjectPropertyElementMain};
}

static bool setOutputProperty(AudioDeviceID device, AudioObjectPropertySelector selector,
                              AudioObjectPropertyElement element, UInt32 size, const void *value) {
    AudioObjectPropertyAddress addr = {selector, kAudioDevicePropertyScopeOutput, element};
    Boolean writable = false;
    return AudioObjectIsPropertySettable(device, &addr, &writable) == noErr && writable &&
           AudioObjectSetPropertyData(device, &addr, 0, NULL, size, value) == noErr;
}

int lanx_macos_audio_mute_system_output(void) {
    // The private aggregate captures the tap. Mute the actual output instead.
    AudioDeviceID device = kAudioObjectUnknown;
    AudioObjectPropertyAddress addr = property(kAudioHardwarePropertyDefaultOutputDevice);
    UInt32 size = sizeof(device);
    OSStatus status = AudioObjectGetPropertyData(kAudioObjectSystemObject, &addr, 0, NULL,
                                                  &size, &device);
    if (status != noErr) return status;
    if (device == kAudioObjectUnknown) return -1;

    const UInt32 mute = 1;
    const AudioObjectPropertyElement main = kAudioObjectPropertyElementMain;
    bool all = setOutputProperty(device, kAudioDevicePropertyMute, main, sizeof(mute), &mute);
    bool left = setOutputProperty(device, kAudioDevicePropertyMute, 1, sizeof(mute), &mute);
    bool right = setOutputProperty(device, kAudioDevicePropertyMute, 2, sizeof(mute), &mute);
    if (all || (left && right)) return 0;

    // Some outputs only expose volume controls. One muted channel is insufficient.
    const Float32 zero = 0.0f;
    if (setOutputProperty(device, kAudioHardwareServiceDeviceProperty_VirtualMainVolume,
                          main, sizeof(zero), &zero) ||
        setOutputProperty(device, kAudioDevicePropertyVolumeScalar, main, sizeof(zero), &zero)) {
        return 0;
    }
    if (!left) left = setOutputProperty(device, kAudioDevicePropertyVolumeScalar, 1, sizeof(zero), &zero);
    if (!right) right = setOutputProperty(device, kAudioDevicePropertyVolumeScalar, 2, sizeof(zero), &zero);
    return left && right ? 0 : -1;
}

// Single producer. A full ring drops input without waiting for the consumer.
static OSStatus inputProc(AudioObjectID device, const AudioTimeStamp *now,
                          const AudioBufferList *input, const AudioTimeStamp *inputTime,
                          AudioBufferList *output, const AudioTimeStamp *outputTime, void *ctx) {
    (void)device; (void)now; (void)inputTime; (void)output; (void)outputTime;
    Tap *t = ctx;
    if (!input || !input->mNumberBuffers) return noErr;
    const AudioBuffer *first = &input->mBuffers[0];
    const bool planar = t->format.mFormatFlags & kAudioFormatFlagIsNonInterleaved;
    const bool stereo = t->format.mChannelsPerFrame >= 2;
    const uint32_t stride = planar ? 1 : t->format.mChannelsPerFrame;
    if (!first->mData || first->mNumberChannels < stride) return noErr;
    const float *left = first->mData;
    const float *right = left + (stereo && !planar ? 1 : 0);
    uint32_t count = first->mDataByteSize / (sizeof(float) * stride);
    if (planar && stereo) {
        if (input->mNumberBuffers < 2 || !input->mBuffers[1].mData) return noErr;
        right = input->mBuffers[1].mData;
        uint32_t available = input->mBuffers[1].mDataByteSize / sizeof(float);
        if (count > available) count = available;
    }
    uint32_t write = atomic_load_explicit(&t->writePos, memory_order_relaxed);
    uint32_t read = atomic_load_explicit(&t->readPos, memory_order_acquire);
    uint32_t freeFrames = RingSize - (write - read);
    if (count > freeFrames) count = freeFrames;
    for (uint32_t i = 0; i < count; ++i) {
        float *dst = t->samples[(write + i) & (RingSize - 1)];
        dst[0] = left[i * stride];
        dst[1] = right[i * stride];
    }
    atomic_store_explicit(&t->writePos, write + count, memory_order_release);
    return noErr;
}

static void *consume(void *ctx) {
    Tap *t = ctx;
    const double step = t->format.mSampleRate / 48000.0;
    double phase = 0;
    int16_t pcm[Chunk * 2];
    size_t filled = 0;
    uint32_t read = 0;
    while (!atomic_load_explicit(&t->stopping, memory_order_acquire)) {
        uint32_t write = atomic_load_explicit(&t->writePos, memory_order_acquire);
        if (write - read < 2) {
            usleep(1000);
            continue;
        }
        const float *a = t->samples[read & (RingSize - 1)];
        const float *b = t->samples[(read + 1) & (RingSize - 1)];
        while (phase < 1.0) {
            for (int ch = 0; ch < 2; ++ch) {
                float value = a[ch] + (b[ch] - a[ch]) * (float)phase;
                pcm[filled * 2 + ch] = (int16_t)lrintf(fminf(32767, fmaxf(-32768, value * 32768)));
            }
            if (++filled == Chunk) {
                t->callback(t->ctx, pcm, Chunk);
                filled = 0;
            }
            phase += step;
        }
        phase -= 1.0;
        atomic_store_explicit(&t->readPos, ++read, memory_order_release);
    }
    return NULL;
}

void lanx_macos_audio_tap_stop(void *handle) {
    Tap *t = handle;
    if (!t) return;
    @autoreleasepool {
        atomic_store_explicit(&t->stopping, true, memory_order_release);
        if (t->proc) {
            AudioDeviceStop(t->device, t->proc);
            AudioDeviceDestroyIOProcID(t->device, t->proc);
        }
        if (t->device) AudioHardwareDestroyAggregateDevice(t->device);
        if (@available(macOS 14.2, *)) {
            if (t->tap) AudioHardwareDestroyProcessTap(t->tap);
        }
        if (t->spawned) pthread_join(t->consumer, NULL);
        if (t->description) CFRelease(t->description);
        free(t);
    }
}

int lanx_macos_audio_tap_set_mute(void *handle, bool mute_local_speaker) {
    Tap *t = handle;
    if (!t) return -1;
    @autoreleasepool {
        if (@available(macOS 14.2, *)) {
            CATapDescription *desc = (__bridge CATapDescription *)t->description;
            desc.muteBehavior = mute_local_speaker ? CATapMutedWhenTapped : CATapUnmuted;
            AudioObjectPropertyAddress addr = property(kAudioTapPropertyDescription);
            return AudioObjectSetPropertyData(t->tap, &addr, 0, NULL, sizeof(desc), &desc);
        }
        return -1;
    }
}

static void *fail(Tap *t, char *buf, size_t len, const char *message, OSStatus status) {
    if (buf && len) snprintf(buf, len, "%s (%d)", message, (int)status);
    lanx_macos_audio_tap_stop(t);
    return NULL;
}

void *lanx_macos_audio_tap_start(bool mute_local_speaker, LanxAudioFrameCallback cb, void *ctx,
                                 char *err_buf, size_t err_buf_len) {
    @autoreleasepool {
        if (@available(macOS 14.2, *)) {
            Tap *t = calloc(1, sizeof(*t));
            if (!t) return fail(NULL, err_buf, err_buf_len, "无法初始化音频采集", -1);
            atomic_init(&t->writePos, 0);
            atomic_init(&t->readPos, 0);
            atomic_init(&t->stopping, false);
            if (!cb) return fail(t, err_buf, err_buf_len, "缺少音频回调", -1);
            t->callback = cb;
            t->ctx = ctx;

            AudioObjectID process = kAudioObjectUnknown;
            pid_t pid = getpid();
            UInt32 size = sizeof(process);
            AudioObjectPropertyAddress addr = property(kAudioHardwarePropertyTranslatePIDToProcessObject);
            OSStatus status = AudioObjectGetPropertyData(kAudioObjectSystemObject, &addr,
                                                         sizeof(pid), &pid, &size, &process);
            NSArray<NSNumber *> *exclude = (status == noErr && process) ? @[@(process)] : @[];
            CATapDescription *desc = [[CATapDescription alloc] initStereoGlobalTapButExcludeProcesses:exclude];
            desc.UUID = [NSUUID UUID];
            desc.name = @"LANX System Audio Tap";
            desc.privateTap = YES;
            desc.muteBehavior = mute_local_speaker ? CATapMutedWhenTapped : CATapUnmuted;
            t->description = (__bridge_retained void *)desc;
            status = AudioHardwareCreateProcessTap(desc, &t->tap);
            if (status != noErr) {
                return fail(t, err_buf, err_buf_len,
                    "无法采集系统音频，请在「系统设置 → 隐私与安全性 → 屏幕与系统音频录制（仅系统音频录制）」中允许 LANX", status);
            }

            NSDictionary *aggregate = @{
                @kAudioAggregateDeviceUIDKey: [NSUUID UUID].UUIDString,
                @kAudioAggregateDeviceNameKey: @"LANX Audio Capture",
                @kAudioAggregateDeviceIsPrivateKey: @YES,
                @kAudioAggregateDeviceTapAutoStartKey: @YES,
                @kAudioAggregateDeviceTapListKey: @[@{
                    @kAudioSubTapUIDKey: desc.UUID.UUIDString,
                    @kAudioSubTapDriftCompensationKey: @YES
                }]
            };
            status = AudioHardwareCreateAggregateDevice((__bridge CFDictionaryRef)aggregate, &t->device);
            if (status != noErr) return fail(t, err_buf, err_buf_len, "无法创建聚合音频设备", status);

            addr = property(kAudioDevicePropertyStreamFormat);
            addr.mScope = kAudioDevicePropertyScopeInput;
            size = sizeof(t->format);
            status = AudioObjectGetPropertyData(t->device, &addr, 0, NULL, &size, &t->format);
            if (status != noErr || !t->format.mChannelsPerFrame) {
                addr = property(kAudioTapPropertyFormat);
                size = sizeof(t->format);
                status = AudioObjectGetPropertyData(t->tap, &addr, 0, NULL, &size, &t->format);
            }
            if (status != noErr || t->format.mFormatID != kAudioFormatLinearPCM ||
                !(t->format.mFormatFlags & kAudioFormatFlagIsFloat) || t->format.mBitsPerChannel != 32 ||
                !t->format.mChannelsPerFrame || !(t->format.mSampleRate >= 8000)) {
                return fail(t, err_buf, err_buf_len, "不支持的系统音频格式", status);
            }
            status = AudioDeviceCreateIOProcID(t->device, inputProc, t, &t->proc);
            if (status != noErr) return fail(t, err_buf, err_buf_len, "无法注册音频回调", status);
            int rc = pthread_create(&t->consumer, NULL, consume, t);
            if (rc != 0) return fail(t, err_buf, err_buf_len, "无法启动音频处理线程", rc);
            t->spawned = true;
            status = AudioDeviceStart(t->device, t->proc);
            if (status != noErr) return fail(t, err_buf, err_buf_len, "无法启动音频设备", status);
            return t;
        }
        return fail(NULL, err_buf, err_buf_len, "需要 macOS 14.2 或更高版本", -1);
    }
}
