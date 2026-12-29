# fuxiOS

**fuxiOS = fuxi & iOS**：在小米 13（fuxi，SM8550）上运行 iPhone 17（V57AP）iOS 27.3.1（24C101）的完整工程。

fuxiOS 由两仓组成：

| 仓 | 内容 |
|---|---|
| 核仓 [magisk317/fuxiCore](https://github.com/magisk317/fuxiCore) | UniXNU core：构建入口、XNU 补丁流水线、prelink fixtures 与重锚、移植文档 |
| 板仓 [magisk317/fuxiOS](https://github.com/magisk317/fuxiOS) | 设备侧：board.toml / 固件配置 / 补丁 / fixtures / 板侧胶合与观察工具 |

## 板仓实现

- **27.3.1（24C101）全链**：fixture 重锚、板 ABI 表重推、固件重建，坐标与实测证据在 `porting.toml` 与 `device/*.json` fixtures。
- **观察与恢复工装**：QUD USB 调试控制台（内核日志 / 远程截图 / 远程重启回 fastboot）、SBU 串口、EDL crashdump 抓取与零手势还槽、启动菜单与显示断路器、panic 屏捕获。全部板侧实现。
- **日常可用性**：显示提交、背光、按键、键盘等交互面修复；逐项见 `porting.toml` findings。

## 编译指南

前置：macOS（Apple Silicon）或 Linux + LLVM ≥19 主机（本地未验证），Python ≥3.12，可用磁盘 ≥150 GiB（含 IPSW 物料缓存），可直连 Apple CDN。

```bash
git clone --recursive https://github.com/magisk317/fuxiCore.git   # 核仓
git clone --recursive https://github.com/magisk317/fuxiOS.git     # 板仓（与核仓同级）
cd fuxiOS
./scripts/package.sh            # deps → preflight → patches → build → pack → verify，产物在 out/
```

`--os` 可指定 profile；其余参数见 `scripts/package.sh` 头部注释与 core 仓 `docs/porting/packaging.md`。

上机分两步。先装 iOS root 镜像（提供系统卷，仅首次安装或更换 root 时需要；fuxi 的目标分区是专用 `unixnu` 分区，构建与安装步骤见核仓 `docs/guide/boot.md`）：

```bash
fastboot devices
fastboot flash unixnu out/fuxi/<os_profile>/<config>/userdata/userdata-root.img
```

再用 boot 镜像启动：先 `fastboot boot <boot.img>`（RAM 启动，不落盘）验证，确认无误后刷入非 Android 的 boot 槽。

> [!WARNING]
> 上机属高风险操作，自行备份。确认 fastboot 可用且掌握强制重启手势；`unixnu` 分区内容会被覆盖；**不要触碰 Android 原槽与 Android 自身分区**；全新设备状态首启需走 iOS 侧 Data 分区擦除。

改动源码时请同步回填 `porting.toml` 对应区域的 findings/evidence（校验脚本：核仓 `scripts/porting-record.py check`）。

## 物料与分发边界

两仓**不分发任何第三方二进制**：Apple 系统物料（IPSW 内容）构建时从 Apple 官方 CDN 自取；
厂商固件（Adreno zap、传感器校装包等）与设备 chip_id 种子不入仓，构建时按脚本提示本地自备（`board.toml` 的 `unique_chip_id` 填自己设备的值）。
构建产物（boot.img 等）含 Apple 代码派生内容，**请勿上传到 Release 或任何公开渠道**——法律与账号风险由上传者承担。

## 交流群

- [Telegram Group](https://t.me/+NR2QaQ4dlEgxYmNl)
- [QQ 频道](https://pd.qq.com/s/bmleyy1mj)

## 许可证

BSD-2-Clause-Patent（见 [LICENSE](LICENSE)，与 core 仓一致）。

## 致谢

基础与参考：

- [UniXNU](https://github.com/UniXNU/UniXNU) —— 本工程的基础框架，感谢；及其设备组件族（`UniXNU-sm8550-common`、`ShengHidInput`、`QcomDwc3`、`QcaBluetooth`、`Ath12kWifi` 等组件仓）
- [Mrioosts/UniXNU-fuxi](https://github.com/Mrioosts/UniXNU-fuxi) 与 [Mrioosts/UniXNU](https://github.com/Mrioosts/UniXNU) —— fuxi 移植的主要参考，感谢
- DarwinBoot —— EFI 引导加载器（UniXNU 组件族成员，`drivers/DarwinBoot` vendored）
- Microsoft [Project Mu](https://github.com/microsoft/mu_basecore)（`mu_basecore`）与 Silicium UEFI 系（`Silicon/Silicium`）—— UEFI 固件基座
- Kerfand（UniXNU-fuxi 世系作者）—— fuxi 显示提交节奏与 UCSI 状态机参考

设备侧驱动与组件：

- [ljhhkx529/QcomXnuUsbDebug](https://github.com/ljhhkx529/QcomXnuUsbDebug) —— QUD USB 调试控制台驱动
- [qusno1/ShengUfs](https://github.com/qusno1/ShengUfs) —— Sheng UFS 存储驱动
- [Oddly Labs/FuxiFtsTouch](https://github.com/OddlyLabs/FuxiFtsTouch) —— fuxi FTS 触摸屏
- [apple-auth/apple-auth](https://github.com/apple-auth/apple-auth) —— Apple 认证组件
- [ianchb/sm8550-mainline](https://github.com/ianchb/sm8550-mainline) —— SM8550 Linux mainline 平台参考

第三方开源：

- Linux 内核社区 —— GPL 部件驱动来源（如 `drivers/QcomIris`，GPL-2.0）
- Apple [Open Source](https://opensource.apple.com/) —— corecrypto 等公开组件与开源授权文本
- [Mbed-TLS](https://github.com/Mbed-TLS/mbedtls) —— TLS/密码学库
- [Unicorn Engine](https://github.com/unicorn-engine/unicorn) —— QEMU-ABI 验证工装

以及所有提供参考实现、文档与 issue 讨论的品牌设备仓作者们。

## 免责声明

本项目非消费级成品：设备经历过解锁、分区与数据擦除操作，设备损坏与数据丢失风险自负。
