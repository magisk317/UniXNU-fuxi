// SPDX-License-Identifier: BSD-2-Clause-Patent
// Publishes the native IOKit "AppleCamera" service matched by iOS 27 CMCapture.framework
// (ProbeCameraDriverService table entry 0: "AppleCamera" -> "/System/Library/MediaCapture/ISP.mediacapture"
// -> "ISPCaptureDeviceCreate"). Phase 1 registers the service with zero camera hardware touches so
// cameracaptured loads our native ISP.mediacapture HAL plugin cleanly; Phase 2 will attach a
// FuxiCameraUserClient backed by SM8550 CCI/CSIPHY/IFE front-camera capture.
#include <IOKit/IOService.h>
#include <IOKit/IOUserClient.h>
#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IODeviceTreeSupport.h>
#include <IOKit/IOLib.h>
#include <libkern/c++/OSBoolean.h>
#include <libkern/c++/OSDictionary.h>
#include <libkern/c++/OSNumber.h>

extern "C" {
// [0] state (1 published; negative on failure), [1] postModLoad status, [2] last torch level, [3] last torch rc
volatile int32_t native_camera_service[4];
IOBufferMemoryDescriptor *fuxi_cam_get_dma_buf(void);
int fuxi_cam_stream_start(uint32_t sensorId, uint32_t modeId, uint32_t *outW, uint32_t *outH, uint32_t *outStride);
int fuxi_cam_stream_stop(void);
int fuxi_flash_set_torch(uint32_t level_milli);
bool fuxi_flash_available(void);
}

class FuxiCameraUserClient : public IOUserClient {
    OSDeclareDefaultStructors(FuxiCameraUserClient)
public:
    bool initWithTask(task_t task, void *security, UInt32 type, OSDictionary *properties) override {
        return IOUserClient::initWithTask(task, security, type, properties);
    }
    bool start(IOService *provider) override {
        if (!IOUserClient::start(provider)) return false;
        /* fuxi(a78): a77 rode 933 byte-identical open lines - identity-carrying
         * witness keeps the first 3 + every 512th, so the retry storm counts
         * itself instead of flooding the console budget. */
        static uint32_t fuxiCamOpens = 0;
        const uint32_t no = ++fuxiCamOpens;
        if (no <= 3 || (no & 0x1FFu) == 0) {
            IOLog("[fuxi-camera] FuxiCameraUserClient opened #%u\n", no);
        }
        return true;
    }
    IOReturn externalMethod(uint32_t selector, IOExternalMethodArguments *args,
                            IOExternalMethodDispatch *, OSObject *, void *) override {
        /* fuxi(a78): a77 died on -22103 "initial configuration has not
         * completed" with ZERO method witness - this names which selectors
         * cameracaptured actually calls (or its absence = the HAL never
         * reached externalMethod). First 16 + every 512th. */
        static uint32_t fuxiCamMethods = 0;
        const uint32_t nm = ++fuxiCamMethods;
        if (nm <= 16 || (nm & 0x1FFu) == 0) {
            const uint64_t s0 = (args && args->scalarInputCount >= 1) ? args->scalarInput[0] : 0;
            const uint64_t s1 = (args && args->scalarInputCount >= 2) ? args->scalarInput[1] : 0;
            IOLog("[fuxi-camera] extMethod#%u sel=%u s0=0x%llx s1=0x%llx nsc=%u nstruct=%u\n",
                nm, selector, (unsigned long long)s0, (unsigned long long)s1,
                (uint32_t)(args ? args->scalarInputCount : 0),
                (uint32_t)(args ? args->structureInputSize : 0));
        }
        if (selector == 0) {
            uint32_t sensorId = (args && args->scalarInputCount >= 1) ? (uint32_t)args->scalarInput[0] : 0;
            uint32_t modeId = (args && args->scalarInputCount >= 2) ? (uint32_t)args->scalarInput[1] : 0;
            uint32_t w = 0, h = 0, stride = 0;
            if (fuxi_cam_stream_start(sensorId, modeId, &w, &h, &stride) != 0) {
                IOLog("[fuxi-camera] extMethod sel=0 stream_start FAILED sensor=%u mode=%u\n",
                    sensorId, modeId);
                return kIOReturnError;
            }
            if (args && args->scalarOutput && args->scalarOutputCount >= 3) {
                args->scalarOutput[0] = w;
                args->scalarOutput[1] = h;
                args->scalarOutput[2] = stride;
                args->scalarOutputCount = 3;
            }
            return kIOReturnSuccess;
        }
        if (selector == 1) {
            fuxi_cam_stream_stop();
            return kIOReturnSuccess;
        }
        /* fuxi(a78): unhandled selectors named, capped - if cameracaptured
         * is waiting for a selector we never answer, this says which. */
        static uint32_t fuxiCamBad = 0;
        if (++fuxiCamBad <= 16) {
            IOLog("[fuxi-camera] extMethod sel=%u UNHANDLED (bad#%u)\n",
                selector, fuxiCamBad);
        }
        return kIOReturnBadArgument;
    }
    IOReturn clientMemoryForType(UInt32 type, IOOptionBits *options, IOMemoryDescriptor **memory) override {
        static uint32_t camMaps = 0;
        if (++camMaps <= 16) {
            IOLog("[fuxi-camera] clientMemoryForType #%u type=%u\n", camMaps, (uint32_t)type);
        }
        if (type != 0 || !memory) return kIOReturnBadArgument;
        IOBufferMemoryDescriptor *buf = fuxi_cam_get_dma_buf();
        if (!buf) return kIOReturnNotReady;
        buf->retain();
        *memory = buf;
        if (options) *options = kIOMapInhibitCache;
        return kIOReturnSuccess;
    }
    IOReturn clientClose(void) override {
        fuxi_cam_stream_stop();
        terminate();
        return kIOReturnSuccess;
    }
};
OSDefineMetaClassAndStructors(FuxiCameraUserClient, IOUserClient)

class AppleCamera : public IOService {
    OSDeclareDefaultStructors(AppleCamera)
public:
    bool startCamera() {
        setProperty("NativeSandboxGrantProcess", "*");
        setProperty("IOUserClientClass", "FuxiCameraUserClient");
        setProperty("FuxiCameraPhase", "2-live-dma");
        setProperty("fuxi-torch-available", kOSBooleanTrue);
        setProperty("fuxi-torch-level", 0ULL, 32);
        /* Publish IODeviceTree:/arm-io/isp (camera-front=1, camera-rear=1, camera-flash=1) matching real V57AP
         * DeviceTree so MobileGestalt reports Front/Rear/Still/Flashlight capabilities and SpringBoard
         * exposes Camera.app and Lock Screen / Control Center Flashlight. */
        if (IORegistryEntry *armIo = IORegistryEntry::fromPath("/arm-io", gIODTPlane)) {
            const uint32_t one = 1;
            setProperty("camera-front", (void *)&one, sizeof(one));
            setProperty("camera-rear", (void *)&one, sizeof(one));
            setProperty("camera-flash", (void *)&one, sizeof(one));
            setProperty("device_type", (void *)"isp", 4);
            setName("isp", gIODTPlane);
            attachToParent(armIo, gIODTPlane);
            armIo->release();
        }
        registerService();
        return true;
    }

    IOReturn setProperties(OSObject *properties) override {
        OSDictionary *dict = OSDynamicCast(OSDictionary, properties);
        if (!dict) return kIOReturnBadArgument;
        /* fuxi(b2): does ANY userland touch our torch convention at all? B1 rode
         * showed the HAL opening the user client but calling no method. */
        static uint32_t camSetProps = 0;
        if (++camSetProps <= 16) {
            OSNumber *lvl = OSDynamicCast(OSNumber, dict->getObject("fuxi-torch-level"));
            IOLog("[fuxi-camera] setProperties #%u n=%u fuxi-torch-level=%d\n", camSetProps,
                  (uint32_t)dict->getCount(), lvl ? (int)lvl->unsigned32BitValue() : -1);
        }
        if (OSNumber *lvl = OSDynamicCast(OSNumber, dict->getObject("fuxi-torch-level"))) {
            uint32_t level = lvl->unsigned32BitValue();
            if (level > 1000u) level = 1000u;
            const int rc = fuxi_flash_set_torch(level);
            native_camera_service[2] = static_cast<int32_t>(level);
            native_camera_service[3] = static_cast<int32_t>(rc);
            setProperty("fuxi-torch-level", static_cast<unsigned long long>(level), 32);
            setProperty("fuxi-torch-available", fuxi_flash_available() ? kOSBooleanTrue : kOSBooleanFalse);
            return (rc == 0) ? kIOReturnSuccess : kIOReturnIOError;
        }
        return kIOReturnSuccess;
    }
};
OSDefineMetaClassAndStructors(AppleCamera, IOService)

extern "C" void fuxi_camera_service_start(void) {
    AppleCamera *cam = OSTypeAlloc(AppleCamera);
    if (!cam || !cam->init() || !cam->attach(IOService::getPlatform())) {
        if (cam) cam->release();
        native_camera_service[0] = -1;
        IOLog("[fuxi-camera] AppleCamera attach failed\n");
        return;
    }
    if (!cam->start(IOService::getPlatform()) || !cam->startCamera()) {
        native_camera_service[0] = -2;
        cam->detach(IOService::getPlatform());
        cam->release();
        IOLog("[fuxi-camera] AppleCamera start failed\n");
        return;
    }
    native_camera_service[0] = 1;
    IOLog("[fuxi-camera] AppleCamera service published\n");
}
