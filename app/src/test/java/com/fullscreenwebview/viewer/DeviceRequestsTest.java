package com.fullscreenwebview.viewer;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import org.json.JSONObject;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;

import okio.Buffer;

public class DeviceRequestsTest {
    private static final String ID = "1d12d46faf1d83bbb01f0f6e018b939e";
    @Rule public TemporaryFolder folder = new TemporaryFolder();

    private JSONObject begin(String method, String path) throws Exception {
        return new JSONObject().put("method", method).put("path", path)
                .put("headers", new JSONObject().put("content-type", "application/json")
                        .put("cookie", "ignored").put("host", "other.invalid")
                        .put("x-dsh-remote-control", "1").put("authorization", "ignored"));
    }

    @Test public void bodyHasExactlyOneConsumerAndCannotCrossDevice() throws Exception {
        try (DeviceRequests first = new DeviceRequests(folder.getRoot());
             DeviceRequests other = new DeviceRequests(folder.getRoot())) {
            JSONObject start = begin("POST", "/remote-web-control/control");
            first.begin(ID, start);
            assertThrows(IOException.class, () -> first.begin(ID, start));
            assertThrows(IOException.class, () -> first.take(ID));
            first.chunk(ID, "eyJhY3Rpb24iOg==");
            first.chunk(ID, "InN0YXR1cyJ9");
            first.end(ID);
            assertThrows(IOException.class, () -> first.chunk(ID, "eA=="));
            assertThrows(IOException.class, () -> other.take(ID));
            DeviceRequests.Upload upload = first.take(ID);
            assertThrows(IOException.class, () -> first.take(ID));
            assertEquals(Map.of("content-type", "application/json", "x-dsh-remote-control", "1"), upload.headers);
            assertTrue(upload.isOneShot());
            assertNull(upload.contentType());
            Buffer bytes = new Buffer();
            upload.writeTo(bytes);
            assertEquals(upload.contentLength(), bytes.size());
            assertEquals("{\"action\":\"status\"}", bytes.readUtf8());
            first.release(ID, false);
            assertThrows(IOException.class, () -> first.take(ID));
        }
    }

    @Test public void uploadsSpillToUnlinkedStorageWithoutChangingBytes() throws Exception {
        try (DeviceRequests requests = new DeviceRequests(folder.getRoot())) {
            requests.begin(ID, begin("POST", "/api/session/uploadFileBinary?name=one%20two"));
            byte[] block = new byte[DeviceRequests.CHUNK];
            Buffer expected = new Buffer();
            for (int i = 0; i < 10; i++) {
                Arrays.fill(block, (byte) (i * 43));
                requests.chunk(ID, Base64.getEncoder().encodeToString(block));
                expected.write(block);
            }
            requests.end(ID);
            assertArrayEquals(new String[0], folder.getRoot().list());
            DeviceRequests.Upload upload = requests.take(ID);
            Buffer sent = new Buffer();
            upload.writeTo(sent);
            assertEquals(expected, sent);
            assertEquals(sent.size(), upload.contentLength());
            requests.release(ID, false);
        }
    }

    @Test public void limitsPathsLoginAndBufferSizesAndCleansUp() throws Exception {
        DeviceRequests requests = new DeviceRequests(folder.getRoot());
        for (String path : new String[]{"/", "//test", "/__login?a=1", "/other", "https://host.invalid/api/a"}) {
            assertThrows(IOException.class, () -> requests.begin(ID, begin("POST", path)));
        }
        JSONObject login = begin("POST", "/__login");
        assertThrows(IOException.class, () -> requests.begin("bad", login));
        assertThrows(IOException.class, () -> requests.begin(ID, begin("GET", "/__login")));
        requests.begin(ID, login);
        requests.chunk(ID, Base64.getEncoder().encodeToString(new byte[4096]));
        assertThrows(IOException.class, () -> requests.chunk(ID, "AA=="));
        requests.expire(ID);
        assertThrows(IOException.class, () -> requests.end(ID));
        requests.begin(ID, begin("POST", "/api/rpc"));
        assertThrows(IOException.class, () -> requests.chunk(ID, "!"));
        assertThrows(IOException.class, () -> requests.chunk(ID,
                Base64.getEncoder().encodeToString(new byte[DeviceRequests.CHUNK + 1])));
        requests.end(ID);
        requests.close();
        assertThrows(IOException.class, () -> requests.take(ID));
        assertThrows(IOException.class, () -> requests.begin(ID, login));
    }

    @Test public void previewBridgeKeepsTheCompleteMultipartHeaderOnlyForRpc() {
        String type = "multipart/form-data; boundary=----formdata-undici-015749003113";
        okhttp3.Response response = new okhttp3.Response.Builder()
                .request(new okhttp3.Request.Builder().url("https://example.invalid/api/workspaceFiles/readBytes").build())
                .protocol(okhttp3.Protocol.HTTP_1_1).code(200).message("OK")
                .header("content-type", type).header("Set-Cookie", "ignored")
                .header("X-RemoteDSH-Multipart", "ignored").build();
        Map<String, String> bridged = DevicePage.responseHeaders(response, true, false);
        assertEquals(type, bridged.get("X-RemoteDSH-Multipart"));
        assertFalse(bridged.containsKey("Content-Type"));
        assertFalse(bridged.containsKey("Set-Cookie"));
        Map<String, String> normal = DevicePage.responseHeaders(response, false, false);
        assertEquals(type, normal.get("Content-Type"));
        assertFalse(normal.containsKey("X-RemoteDSH-Multipart"));
        okhttp3.Response json = response.newBuilder().header("Content-Type", "application/json").build();
        assertFalse(DevicePage.responseHeaders(json, true, false).containsKey("X-RemoteDSH-Multipart"));
    }

    @Test public void externalChatImagesAreBrowserOnlyAndNeverPagesOrCredentialedRequests() {
        String url = "https://cdn.example.com/cover?id=1";
        Map<String, String> image = Map.of("Accept", "image/avif,image/webp,image/*,*/*;q=0.8");
        assertTrue(DevicePage.externalImage(url, "GET", false, image));
        assertTrue(DevicePage.externalImage(url, "GET", false, Map.of("sec-fetch-dest", "image")));
        assertFalse(DevicePage.externalImage(url, "POST", false, image));
        assertFalse(DevicePage.externalImage(url, "GET", true, image));
        for (String blocked : List.of("http://cdn.example.com/icon", "https://192.168.1.3/photo",
                "https://host.remotedsh.invalid/photo", "https://host.local/photo", "https://user@cdn.example.com/icon")) {
            assertFalse(DevicePage.externalImage(blocked, "GET", false, image));
        }
        for (String name : List.of("Cookie", "authorization", "SEC-FETCH-DEST")) {
            assertFalse(DevicePage.externalImage(url, "GET", false, Map.of("Accept", "image/png", name, "script")));
        }
    }

    @Test public void previewUrlsAreLimitedToLocalChildFrames() {
        String origin = "https://device.remotedsh.invalid";
        String url = "blob:" + origin + "/a0b1c2d3-4e5f-4321-8123-aabbccddeeff";
        assertTrue(DevicePage.localPreview(origin, url, false));
        assertTrue(DevicePage.localPreview(origin, "about:srcdoc", false));
        assertFalse(DevicePage.localPreview(origin, url, true));
        assertFalse(DevicePage.localPreview(origin, "about:srcdoc", true));
        assertFalse(DevicePage.localPreview(origin, url.replace("device.", "different."), false));
        assertFalse(DevicePage.localPreview(origin, "https://example.test/", false));
    }

    @Test public void virtualOriginsAreUniqueAndNeverAuthorizeExternalPages() throws Exception {
        TrustedDevice device;
        try (InputStream cert = Files.newInputStream(Path.of("src/main/res/raw/remotedsh_lan_ca.pem"))) {
            device = TrustedDevice.read(cert);
        }
        String first = DevicePage.origin(device.id);
        String second = DevicePage.origin(TrustedDevice.create("Another", device.origin, device.ca).id);
        assertNotEquals(first, second);
        assertEquals("/api/file?name=a%20b", DevicePage.path(first, first + "/api/file?name=a%20b#local"));
        assertEquals("/", DevicePage.path(first, first));
        for (String url : new String[]{second, first + "@evil.invalid/", first + ".evil.invalid/",
                first + ":444/", first + "//other", first + "/?%74oken=example", device.origin,
                first.replace("https:", "http:"), "file:///tmp/", "javascript:void(0)"}) {
            assertNull(url, DevicePage.path(first, url));
        }
        assertTrue(WebMicrophone.trusted(first, first + "/", first));
        assertFalse(WebMicrophone.trusted(second, first + "/", first));
        assertFalse(WebMicrophone.trusted(first, first + "/__login", first));
    }
}
