# 小米 13（`fuxi`）

小米 13（`fuxi`，SM8550 / 骁龙 8 Gen 2）的 UniXNU 格式 2（`schema_version = 2`）设备仓库。共享 SM8550 支持固定在 [feeds.toml](feeds.toml)，配套 UEFI 固件仓库为 `uefi-fuxi`。

- **目标系统输入**：iPhone 17 标准版（`iPhone18,3` / `V57AP`），iOS 27.0.1（`24A446`，`arm64e`），XNU 编译基线 `12377.121.6`。

## 当前已实机验证功能

- ✅ **UEFI 与内存窗口**：`SimpleFbDxe`（1080×2400×32）+ `UniXNU` + `DarwinBoot`（PoC 清缓存）+ `FuxiPayloadRamDiskDxe`，在高位连续 9 GiB DRAM（`0x8c0000000..0xb00000000`）划出 **8 GiB** 窗口（`0x8c0004000..0xac0004000`，距首个高位保留区留 926 MiB 余量）；`boot.img` 体积严格控制在 `<= 185 MiB`（匹配小米 13 192 MiB `boot_a`/`boot_b` 分区）。
- ✅ **内核、全系统 24 MHz 虚拟时基、CPUFreq 与温控**：8 核 SMP（SM8550 `Affinity1` MPIDR 掩码）、EPSS 三域 CPU/L3/LPDDR5X 动态调频与触摸/按键/GPU 即时唤醒提频、TSENS v2 温度监控与 75 °C 睿频温控、**全系统 24 MHz 虚拟时基**（内核与用户态 `CNTVCT_EL0` 精确 `5/4` 缩放 19.2 MHz → 24 MHz，消除 CoreAudio / HapticSynth 时钟漂移）、原生 ARM64e PAC、47 位用户态 4 级页表（`T0SZ_USER=17`）、8 GiB Shared Region、4 KiB 内核上的 16 KiB `dyld` chained-fixup 拼页、16-bit ASID、`BOOTSTRAP_TABLE_SIZE=34` 页，以及 V57AP AMFI / Sandbox / APFS / IOGPU / CoreCrypto 符号绑定与精简 text-fixup。
- ✅ **存储、持久化 Data 与内置 App**：`ShengUfs`（`ufshc@1d84000` + `apps-smmu@15000000` stream `0x60` VA64 bypass）从独立 **140 GiB** `unixnu` GPT 分区（`sda33`，与安卓 `userdata` 完全隔离）完成 RSA-3072 + ARV 校验挂载 `Rave24A446.V57OS` 与 `Rave24A446.V57SystemCryptex`；`NativeRamBlock` 抢占 `disk0` 挂载 **119 GiB（设置中精确显示 `128 GB`）** 持久化写回 UFS `Data` 卷（`data-persist=2`，重启自动续接），通过 `owner-staged-apps=1` 联合挂载 `/Applications` 并恢复全部系统内置 App。
- ✅ **图形显示、DPU 直出、OLED 背光与桌面组件**：`GopFramebuffer`（`NativeLegacyDisplay` 逻辑画布 `1206×2622@3x` / `402×874 pt`、`artwork-device-subtype=2622` 与 iPhone 17 `V57AP` 原生一致，支持便捷访问 Reachability 与画中画 PiP）+ SM8550 DPU 9.0 `VIG0` QSEED4 实时硬件缩放直出 `1080×2400` 60 Hz 命令模式 8-bit `BGRA` + DSI DCS OLED 平滑感知曲线背光与自动亮度/熄屏联动 + `AppleKeyStoreState` + `Adreno740`（GMU / GX / GPU SMMU / 小米量产签名 `a740_zap.mbn` / IO 一致性 / DCVS）+ `NativeAdrenoMetal`（Turnip Darwin + `metal2vulkan` + `AirNir` + `fb-bgra=1`）；完整控制中心图标、锁屏壁纸库、桌面/负一屏地图小组件已正常加载。
- ✅ **触摸、按键、唤醒与线性马达震动**：ST FTM5 10 指多点触摸、边缘手势与原生点击亮屏（Tap-to-Wake，`FuxiTapToWakeCore`）、基于 ADSP 陀螺仪/距感的原生抬起唤醒（Raise-to-Wake，`FuxiRaiseToWakeCore`）与自动息屏（Auto-Lock）、原生内核 `IOHIDEventService` 电源/音量键（`FuxiButtonProbe` + `FuxiHidButtons`）、PM8550B `HAP525_HV` LRA 线性马达与 `AHSFirmwareReadyNotifier`（系统触感反馈、桌面长按、铃声同步震动、主动刹车）。
- ✅ **原生传感器栈与 GNSS 定位**：SM8550 ADSP/SSC QSH 原生传感器栈（`SensorsCore` / `fuxi_sensors` / 独立守护进程 `fuxi-sensord` + 虚拟 SPU HID 6 轴融合 `FuxiSpuClient`，支持加速度计、陀螺仪、磁力计、距感、环境光；已实机验证自动旋转、指南针、测距仪水平仪与 CoreBrightness 自动亮度）+ 原生 SM8550 MPSS GNSS / QMI LOC 定位（`package/gnss/*` + `FuxiGnss` + CoreLocation，地图定位已可用）。
- ✅ **物理手电筒与摄像头框架**：PM8550 4 通道 MVFLASH 物理闪光灯/手电筒（`FuxiFlashCore` + `FuxiFlashProbe`，支持锁屏与控制中心长按开关）+ SM8550 4 摄 Live DMA 采集框架与 `ISP.mediacapture`（前置可用，后置持续联调中）。
- ✅ **音频扬声器与麦克风录音**：ADSP PIL 认证启动（GLINK / QRTR / GPR / AudioReach / `audiopd`）+ 双 CS35L41 立体声扬声器 + WCD9385 底部主麦 `AMIC1`（`BOB1` 3.3 V + `MICBIAS1` 2.75 V + `ADC1` + SoundWire Master DP2 CH1/Lane2）+ V57AP 原生 `AID8023` VirtualAudio 路由与 `ShengAudio.driver` CoreAudio HAL 插件（控制中心/按键调音量、铃声/浏览器媒体播放、语音备忘录录音回放均已实机验证）。
- ✅ **无线、快充与原生 USB**：WCN7850 Wi-Fi（PCIe0 / MHI / `Ath12kWifi` + `en0` BPF 抓包通路 + `APPLE80211_IOC_RSSI_BOUNDS` 自动连接 + 事件过滤 `ioctl 564`）、QCA 蓝牙（`QcaBluetooth`）、ADSP PMIC GLINK 单电芯电池遥测（`ShengBattery` `IOPMPowerSource`）+ **67W MiPPS 快充协议**（`ShengChargeAuth` + `qcom-ucsi-mipps.patch`）、**原生 Apple USB Device 模式**（`QcomDwc3` + `AppleUSBXDCI` + `AppleUSBDeviceMux`，默认 `usb=1`，支持爱思助手/Finder 配对与 `syslog_relay`；CI 可勾选 `usb_debug=true` 切换回 `QcomXnuUsbDebug` COM3 串口调试）。
- ✅ **机内 Apple ID 与应用生态**：AppSync 运行时签名放行（`appsync=1`）+ **全机内 Apple ID / iCloud / 信任设备列表 / App Store 登录兼容层**（`FuxiAppleID` + Redwood 纯 C++20 `fuxi-anisetted` + 机内 Unicorn x86-64 `fuxi-sapd` Absinthe/Mescal 签名与 FairPlay 通路）。

## 🚧 下一步计划（Next Steps）

- **后置摄像头联调**：定位并修复后置主摄在 `FuxiCamSensorProbe` / `FuxiIspCapture` 链路中的成像与预览问题。
- **GPU 与视频硬解**：持续完善 `NativeAdrenoMetal`（覆盖率、性能与 YCbCr `IOSurface` 色彩转换）并接入 `QcomIris`（VPU30）硬件视频解码。
- **基带与生态完善**：探索 SM8550 MPSS 蜂窝基带通路、iCloud 数据同步与 APNs 推送通知。
- **电源管理与体验打磨**：系统深度休眠唤醒（Suspend/Resume）、听筒与副麦映射、PM8550B FIFO 波形震动精调、120 Hz 刷新率适配。

完整子系统迁移与硬件验证记录见 [porting.toml](porting.toml)。

---

## 推荐构建方式：GitHub Actions（`macos-26` CI）

由于 iOS 27 (`24A446`) 为全栈 `arm64e`（依赖 Apple Xcode Clang / `ld64` / `iPhoneOS SDK` 以及 macOS 原生 `aea` 与 `hdiutil`），推荐使用仓库内置的 [.github/workflows/package.yml](.github/workflows/package.yml) 在 `macos-26` 上构建：

1. 在你的 fork 仓库 Settings → Secrets 中配置：
   - `UNIXNU_UNIQUE_CHIP_ID`（8–16 位十六进制设备种子）
   - `FUXI_A740_ZAP_MBN_B64`（直接取设备 `/odm/firmware/a740_zap.mbn` 得到的 12,088 字节小米量产签名 `a740_zap.mbn` 的 base64（OS3.0.310 现役，sha256 c6e6297e05dd...；dmesg 实证 GPU 固件即由 odm 路径加载；`/vendor/firmware_mnt/image/` 下没有 a740_zap，且分片拼接只有 9,160 字节而非 12,088），不入库）
   - `FUXI_SENSORS_PACK_B64`（通过 `scripts/make-sensor-pack.py` 从小米 13 Android 分区打包的 `SSCPACK1` 传感器配置包经 `gzip` + `base64` 编码，用于 ADSP 传感器注册表，不入库）
   - `FUXI_FP_ENGINES_URL`（可选，自定义 FairPlay 引擎包 URL）
2. 打开 Actions → **package** → **Run workflow**：
   - `os`：`ios-27.0.1-24A446-v57ap`
   - `usb_debug`：默认 `false`（原生 Apple USB Device 模式 `usb=1`）；需要抓串口内核日志时勾选 `true`（生成 `-usb-debug` 产物，启用 COM3 `QcomXnuUsbDebug`）。
   - 仅需构建启动镜像（`boot.img`、`payload.img`、`kernel.macho`、`fuxi-data.dbr`）：保持 `root_image=false`、`root_image_only=false`。
   - 需要生成刷入独立 `unixnu` 分区的根文件系统稀疏镜像（`userdata-root-sparse.img`）：勾选 `root_image_only=true`（快速通道）或 `root_image=true`。
3. 下载产物并按需刷入/启动（纯内存启动 `boot.img` 不修改安卓 `boot`/`vendor_boot`/`super` 分区）：
   ```powershell
   # 仅首次需要：将根镜像刷入独立 140 GiB unixnu 分区（不影响 Android userdata）
   fastboot flash unixnu userdata-root-sparse.img

   # 每次测试：纯内存启动（重启即退出）
   fastboot boot boot.img
   ```

---

## 本地提交前自检（Linux / WSL2 / macOS）

在提交代码并推送到 CI 前，建议运行 4 秒本地全量门禁脚本，提前拦截补丁冲突、脚本语法/AST 错误、DTS 错误、HAL/内核 ABI 回归和 `porting.toml` 缺漏：

```bash
python3 scripts/pre-push-check.py
```

该脚本自动执行 7 项检查：配置与 `kernel_args` / `boot.img` 预算、全部 113 个 XNU 补丁校验与 `kern_exec.c` 补丁链连续应用、33 个 Python 构建脚本 AST 静态审计、`dts/fuxi.dts` 编译、11 套主机端 C/C++ ASan+UBSan 单元测试（Audio HAL 数学、相机像素填充、Anisette HTTP、Absinthe NAC、PM8550B 震动、PM8550 闪光灯、点击亮屏、温控策略、ThermalLevel、Wi-Fi 状态机与协议）、跨归档符号与 `IOLog` 参数检查、以及 `porting-record.py check`。

---

## 本机从零构建步骤

### 1. 准备主机工具

- **macOS（推荐，支持完整 arm64e 内核 + APFS Data seed 构建）**：
  ```bash
  brew install dtc llvm lld cmake mtools openssl@3 blacktop/tap/ipsw
  ```
- **Ubuntu 24.04 / WSL2（支持 `pre-push-check.py`、配置校验、UEFI 固件构建、Payload 与 `boot.img` 打包）**：
  ```bash
  sudo apt update
  sudo apt install -y git python3 make build-essential uuid-dev \
    clang-18 lld-18 llvm-18 device-tree-compiler mtools
  ```

### 2. 克隆三个仓库到同一目录

```bash
mkdir -p ~/unixnu && cd ~/unixnu
git clone --recurse-submodules https://github.com/Mrioosts/UniXNU.git
git clone --recurse-submodules https://github.com/Mrioosts/UniXNU-fuxi.git
git clone --recurse-submodules https://github.com/Mrioosts/uefi-fuxi.git
```

如果 `UniXNU/profiles/os/ios-27.0.1-24A446-v57ap` 尚未存在，建立一次软链接：

```bash
cd ~/unixnu/UniXNU
ln -s ../../../UniXNU-fuxi/os-profiles/ios-27.0.1-24A446-v57ap profiles/os/ios-27.0.1-24A446-v57ap
```

### 3. 解析配置与检查补丁序列

```bash
cd ~/unixnu/UniXNU
./unixnu defconfig fuxi_defconfig -D ../UniXNU-fuxi
./unixnu fetch -D ../UniXNU-fuxi
../UniXNU-fuxi/scripts/package.sh --os ios-27.0.1-24A446-v57ap --check --no-deps
```

### 4. 生成 Data Seed 与构建完整包（macOS）

```bash
cd ~/unixnu/UniXNU-fuxi

# 1. 拉取并打包 Apple StaticTrustCache + SystemTrustCache
static=$(python3 ../UniXNU/unixnu ipsw fetch --os ios-27.0.1-24A446-v57ap -D . StaticTrustCache | tail -n 1)
systemos=$(python3 ../UniXNU/unixnu ipsw fetch --os ios-27.0.1-24A446-v57ap -D . "Cryptex1,SystemTrustCache" | tail -n 1)
python3 ../UniXNU/scripts/bundle-ipsw-trust.py /tmp/apple-trust.bundle "$static" "$systemos"

# 2. 生成 119 GiB（127.78 GB，设置显示 128 GB）持久化稀疏 APFS Data seed 并绑定其卷 UUID 到 configs/fuxi_defconfig
python3 scripts/prepare-fuxi-data-seed.py \
  --os ios-27.0.1-24A446-v57ap \
  --output /tmp/fuxi-data.dbr \
  --gib 119 \
  --reuse \
  --skip-setup \
  --update-defconfig configs/fuxi_defconfig

# 3. 完整编译内核、预链接 kext、构建 UEFI、打包 payload.img 与 boot.img
UNIXNU_UNIQUE_CHIP_ID=12345678 scripts/package.sh \
  --os ios-27.0.1-24A446-v57ap \
  --uefi ../uefi-fuxi \
  --edk2 ../uefi-fuxi/Mu_Basecore \
  --trust-cache /tmp/apple-trust.bundle \
  --data-ramdisk /tmp/fuxi-data.dbr
```

最终产物位于 `../UniXNU/out/fuxi/ios-27.0.1-24A446-v57ap/fuxi/`：
- `kernel/kernel.macho`
- `payload/payload.img`
- `boot/boot.img`（及校验清单 `package.manifest.json`）

### 5. 临时上机启动（仅加载到 RAM）

手机解锁 Bootloader 并进入 Fastboot 模式后执行（不刷写内核分区）：

```bash
fastboot boot out/fuxi/ios-27.0.1-24A446-v57ap/fuxi/boot/boot.img
```

若在 WSL2 / Windows 侧执行 Fastboot，可在 Windows PowerShell 中直接启动：

```powershell
fastboot.exe boot "D:\Downloads\ios-27.0.1-24A446-v57ap\fuxi\boot\boot.img"
```

---

## 参考文档

- [UniXNU 官方设备仓库指南](https://unixnu.com/zh/porting/device-repository)
- [UniXNU 构建与启动](https://unixnu.com/zh/building)
- [UniXNU 移植步骤](https://unixnu.com/zh/porting/steps)
- [UniXNU 移植记录规范](https://unixnu.com/zh/porting/records)
- [OS 字段参考来源](https://github.com/akshaynexus/OneiOS/blob/143d4cdc7690b295a8edca07ea570e0071c0cbe1/kernel/unixnu/profiles/os/ios-27.0.1-24A446/profile.toml)
