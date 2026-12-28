# RemoteDSH 1.4.0（Android 7.0 及以上）

## 连接和升级

1. 在 DSH 主机端开启支持 Wi-Fi 自动寻址的远程网页控制。默认入口是 `https://remotedsh-9e3d5b406ffd.local:3081`。本地网络支持 mDNS 时，主机更换内网 IPv4 后无需重填网址。登录页只需输入主机的访问口令，不要把口令放在网址中。
2. 首次覆盖升级时，若只保存了 `192.168.2.5:3081` 或构建时配置的兼容 IP 的根地址（HTTP 或 HTTPS，端口 3081），自动换为上述域名。新域名不继承旧 IP 的 Cookie、配对或其他参数。自定义路径、查询、片段、其他站点或多行设置不自动切换域名；旧 HTTP 只升级到相同主机的 HTTPS 并去掉登录 `token`。后续手动改回 IP 时不会再次迁移。
3. 长按图标 →「更换网址」，或在浏览历史起点按返回键。每行填写一个可信 HTTPS 入口；删除整行即可移除。保存并连接后，若只有一个可用入口会自动打开，多个可用时可自行选择。

### Wi-Fi 换网或暂时断网

- 单独使用默认根地址时，若初始加载遇到临时网络错误或已配对的探测不可用，会在前台按 2、4、8 秒间隔重试。重新连上 Wi-Fi、返回前台或点击「重试」可再试。不会在后台持续探测，不扫描内网，不自动改用 IP、其他端口或 HTTP。
- 主机重启、切换网络或旧会话失效时可能需要重新登录。为保留未发送的草稿，不会强制刷新已打开的页面。如未自行恢复，请先复制草稿，再长按图标 →「更换网址」→「保存并连接」。
- HTTPS/WSS 不要求客户端与主机处于同一网段，但需要网络路由可达、端口允许连接，并通过证书校验和登录。`.local` 的 mDNS 发现仅限本地链路，跨网段、部分 VPN 或禁用组播时可能无法解析。若主机当前 IP 匹配「更换网址」列出的地址，可以手动输入对应的 `https://IP:3081`；设备间完全隔离时，手填地址也无法连接。

RemoteDSH 内网入口只使用 HTTPS/WSS 3081，不接收其他自动别名。Android Network Security Config 仅对上述完整域名、旧地址 `192.168.2.5` 和可选的单个兼容 IP 信任内置的专用 CA 公开证书，不包括子域名；其他主机仅使用系统信任根。证书错误会阻止连接，无需向系统安装 CA。主机更换 CA 后，需要替换 `app/src/main/res/raw/remotedsh_lan_ca.pem`、更新 `WebAddress.java` 和 `app/src/main/templates/network_security_config.xml` 中的域名（证书 DER 的 SHA-256 前 12 位小写十六进制）及对应测试，再重建应用。不要把私钥放进工程。

对其他手动配置的 HTTPS 站点，仍支持已配对插件提供的 HTTPS 线路。冷启动并行探测可用地址，只有一条时直接打开，多条时按响应顺序列出。测速不携带登录 Cookie 或 `token`；别名不接收原网址的路径、查询参数和片段。反向代理需原样转发 `/__remote-dsh/connections` 和 `/__remote-dsh/probe` 及探测头。普通文件上传、下载及 Blob 保存仍可使用。

## 语音输入

直接使用 DSH 会话输入框的麦克风按钮。网页通过 WebView 的 `getUserMedia` 获取音频，应用不录制音频、不注入代录接口，也不会为听写打开文件选择器。仅在当前可见的可信 HTTPS 页面发起同源的纯麦克风请求、且缺少 Android 录音权限时，系统才会询问。已授权时不再弹框。若曾拒绝权限，请在 Android 应用设置中检查麦克风权限。

## 构建与单元测试

使用 JDK 17、Android SDK 36 和可用的 Gradle 工具链。依赖已缓存时可离线构建：

```sh
gradle --offline :app:assembleDebug :app:testDebugUnitTest
gradle --offline :app:assembleDebugAndroidTest
```

需要在不能解析 `.local` 的网络上手动直连另一地址时，可额外指定主机的一个 RFC 1918 私有 IPv4（示例地址请按需替换）：

```sh
gradle --offline -PremoteDshLanIp=192.168.50.20 :app:assembleDebug :app:testDebugUnitTest
```

该参数同步生成 APK 内的精确信任范围、手动入口提示与迁移规则，不会改动默认域名。地址对 APK 接收者可见，请勿将部署参数或定制安装包提交到公开仓库。若不传此参数，默认仅包含稳定域名和旧地址。

JVM 网络测试用 JDK `keytool` 生成临时回环测试证书，无需内网网关或其私钥。单独的 `com.fullscreenwebview.viewer.test/com.fullscreenwebview.viewer.HttpsProbe` 仪器测试只适用于 Android 9 及以上。在目标应用上下文中使用独立 WebView 数据目录，禁止 Cookie，只加载内网 HTTPS `/__login`，检查证书、安全上下文、`getUserMedia` 和 `MediaRecorder` 是否可用。它不登录、不调用录音接口、不请求权限、不读取或清除正常配置。构建测试包不会运行设备测试。
