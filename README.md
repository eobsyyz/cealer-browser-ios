# Cealer Browser for iPadOS / iOS

基于 [SpaceTimee/Sheas-Cealer](https://github.com/SpaceTimee/Sheas-Cealer)、[SpaceTimee/Cealing-Host](https://github.com/SpaceTimee/Cealing-Host) 与 [xihale/snirect](https://github.com/xihale/snirect) Go 代理核心构建的 **iPadOS / iOS 17+ 内置浏览器**。

## 为什么能用免费 Apple ID + Sideloadly 安装？

系统级 VPN 工具需要 `com.apple.developer.networking.networkextension`（`packet-tunnel-provider`）与 App Group 权限，Apple 仅向付费开发者账号（\$99/年）开放，免费账号用 Sideloadly 签名会失败或无法启动隧道。

本项目采用 **应用内代理 + `WKWebsiteDataStore.proxyConfigurations`（iOS/iPadOS 17+）** 架构：

- **零 VPN / NetworkExtension 权限**
- **零 App Group 权限**
- **单 Target 无扩展**（不占用免费账号 3 个 App ID 配额）
- 直接在应用进程内启动 `127.0.0.1` Go 本地 SNI 改写代理（128 MiB 软内存上限，不受 50 MiB NE 内存限制）
- 使用 Sideloadly 搭配**免费 Apple ID** 即可直接签名安装到 iPad mini 8（每 7 天续签一次即可）

## 核心特性

1. **自动拉取 GitHub 最新 `Cealing-Host.json` 并热重载**
   - 启动时自动检查更新（默认每 12 小时，支持手动一键同步）
   - 依次尝试 GitHub raw → GitLab 镜像 → jsDelivr 镜像，走直连 Hosts-IP + 空 SNI 通道
   - 校验通过后原子替换缓存并即时热重载，无需重启 App
2. **规则库全部网站导航页**
   - 按分类检索当前生效规则库中的**所有网站**，显示目标 IP、SNI 策略及规则来源（内置 / GitHub 上游 / 自定义），点击即在新标签页打开
3. **自定义规则覆盖 & 排除域名**
   - 内置编辑器支持直接粘贴 `Cealing-Host` 数组或 Overlay JSON 对象，立即校验热重载
4. **本地 Root CA 安全校验**
   - 内置严格锚定校验（仅信任本机生成的 Root CA 私钥签发的证书）
   - 同时支持一键拉起 Safari 安装 `.mobileconfig` 描述文件（推荐完成系统完全信任以完整支持 WebSocket、图片子资源与登录验证）
5. **iPad mini 8 体验优化**
   - 多标签页、桌面版 User-Agent、Split View / Slide Over、全方向旋转、书签、分享、下拉刷新
6. **关于 Pixiv 的客观说明**
   - `*pximg.net`（图床 CDN）仍在官方 `Cealing-Host.json` 中；
   - `*.pixiv.net` 与 `*.fanbox.cc` 因 Pixiv 源站不再接受空/伪造 SNI（返回 `403`/`421`）已于 2026-10-31 被上游移除。若上游恢复规则，点击「立即更新」即可自动生效；也可在「设置 → 自定义规则」中自行测试覆盖。

## Sideloadly 部署步骤（iPad mini 8）

1. 前往本仓库 **Releases** 下载最新的 `CealerBrowser-ios-arm64-*.ipa`。
2. 电脑打开 **Sideloadly**，数据线连接 iPad mini 8（确保已开启 iPad 的**开发者模式**：`设置 → 隐私与安全性 → 开发者模式`）。
3. 将 `.ipa` 拖入 Sideloadly，填入你的 **Apple ID**（免费账号即可），点击 **Start** 等待签名并安装完成。
4. 安装后在 iPad 上信任开发者：`设置 → 通用 → VPN 与设备管理 → 开发者 App → 信任`。
5. 打开 **Cealer 浏览器**，代理会自动启动并自动从 GitHub 拉取最新 `Cealing-Host.json`。
6. **（强烈推荐）安装并完全信任本地 Root CA**：
   - App 内点击「设置 → CA 证书 → 在 Safari 中下载并安装 `.mobileconfig` 描述文件」
   - `设置 → 已下载描述文件`（或 `通用 → VPN 与设备管理`）安装 **Cealer Browser Root CA**
   - **`设置 → 通用 → 关于本机 → 证书信任设置`** → 开启 **Cealer Browser Root CA** 开关

## 致谢与许可

- [SpaceTimee/Sheas-Cealer](https://github.com/SpaceTimee/Sheas-Cealer) & [SpaceTimee/Cealing-Host](https://github.com/SpaceTimee/Cealing-Host)
- [xihale/snirect](https://github.com/xihale/snirect)（MIT License）
- 本项目仅供网络安全研究与抵御非法网络监听使用。
