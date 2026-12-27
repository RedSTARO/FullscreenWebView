# RemoteDSH 1.3.0（Android 7.0 及以上）

## 连接和升级

1. 在 DSH Desktop 中开启远程访问，并确认内网 HTTPS 网关可用。首次打开应用时，若没有已保存的网址，会直接连接 `https://192.168.2.5:3081`。请在网关登录页输入访问口令。
2. 从 1.2.0 覆盖升级时，原内网 HTTP 入口改为同一 IP 和端口的 HTTPS，保留已配对的探测身份、路径和非登录参数。旧网址里的 `token` 不会用于升级登录。旧版的 `localhost:3081`、`127.0.0.1:3081` 等本机 HTTP 地址不转移到其他主机。HTTPS 使用独立会话，升级后可能需要重新登录。
3. 长按应用图标，选择「更换网址」，或在浏览历史起点按返回键。每行可填写一个可信 HTTPS 入口；删除整行即可移除。点击「保存并连接」应用更改。已有的其他手动 HTTPS 入口及配对仍可使用，其他手动 HTTP 入口升级到原主机的 HTTPS。不能连接时可重试、更换网址或手动重新配对。

内网网关只使用上述 HTTPS 地址，不使用主机广告的备用地址。应用通过 Android Network Security Config 仅为 `192.168.2.5` 信任随包提供的内网 CA 公共证书，其他主机使用系统信任根。证书错误会阻止连接；无需向 Android 或浏览器安装 CA。不要把私钥放进工程。内网 CA 更换后，需要更新 `app/src/main/res/raw/remotedsh_lan_ca.pem` 并重建应用。

对其他手动配置的 HTTPS 站点，仍支持已配对插件提供的 HTTPS 线路。冷启动并行探测可用地址，只有一条时直接打开，多条时按响应顺序列出。测速不携带登录 Cookie 或 `token`；别名不接收原网址的路径、查询参数和片段。反向代理需原样转发 `/__remote-dsh/connections` 和 `/__remote-dsh/probe` 及探测头。普通文件上传、下载及 Blob 保存仍可使用。

## 语音输入

直接使用 DSH 会话输入框的麦克风按钮。网页通过 WebView 的 `getUserMedia` 获取音频，应用不录制音频、不注入代录接口，也不会为听写打开文件选择器。仅在当前可见的可信 HTTPS 页面发起同源的纯麦克风请求、且缺少 Android 录音权限时，系统才会询问。已授权时不再弹框。若曾拒绝权限，请在 Android 应用设置中检查麦克风权限。

## 构建与单元测试

使用 JDK 17、Android SDK 36 和可用的 Gradle 工具链。依赖已缓存时可离线构建：

```sh
gradle --offline :app:assembleDebug :app:testDebugUnitTest
gradle --offline :app:assembleDebugAndroidTest
```

JVM 网络测试用 JDK `keytool` 生成临时回环测试证书，无需内网网关或其私钥。单独的 `com.fullscreenwebview.viewer.test/com.fullscreenwebview.viewer.HttpsProbe` 仪器测试只适用于 Android 9 及以上。在目标应用上下文中使用独立 WebView 数据目录，禁止 Cookie，只加载内网 HTTPS `/__login`，检查证书、安全上下文、`getUserMedia` 和 `MediaRecorder` 是否可用。它不登录、不调用录音接口、不请求权限、不读取或清除正常配置。构建测试包不会运行设备测试。
