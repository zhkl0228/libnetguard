package com.github.netguard.vpn.tcp;

import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * An upstream HTTPS proxy, CONNECT inside TLS to the proxy: the way
 * {@code curl -x https://user:password@host --proxy-header 'Name: value'} goes out. Plain http proxies are not
 * supported.
 * {@link com.github.netguard.vpn.AcceptTcpResult.AcceptResultBuilder#enableHttpsConnectProxy(HttpsConnectProxy, String)}
 * sends a connection through it.
 */
public class HttpsConnectProxy {

    /**
     * @param uri {@code https://}, with {@code user:password@} for Basic authorization; port 443 when it has none
     */
    public static HttpsConnectProxy create(String uri) {
        URI parsed = URI.create(uri);
        if (!"https".equals(parsed.getScheme())) {
            throw new IllegalArgumentException("Only https proxies are supported: " + uri);
        }
        int port = parsed.getPort() == -1 ? 443 : parsed.getPort();
        String userInfo = parsed.getRawUserInfo();
        String authorization = null;
        if (userInfo != null) {
            String credentials = URLDecoder.decode(userInfo, StandardCharsets.UTF_8);
            authorization = "Basic " + Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
        }
        return new HttpsConnectProxy(parsed.getHost(), port, authorization, Collections.emptyMap());
    }

    private final String host;
    private final int port;
    private final String authorization;
    private final Map<String, String> headers;

    private HttpsConnectProxy(String host, int port, String authorization, Map<String, String> headers) {
        this.host = host;
        this.port = port;
        this.authorization = authorization;
        this.headers = headers;
    }

    /**
     * The same proxy with one more header on its CONNECT requests (curl's --proxy-header)
     */
    public HttpsConnectProxy withHeader(String name, String value) {
        Map<String, String> headers = new LinkedHashMap<>(this.headers);
        headers.put(name, value);
        return new HttpsConnectProxy(host, port, authorization, Collections.unmodifiableMap(headers));
    }

    /**
     * The same proxy with other credentials, e.g. a user name naming another exit
     */
    public HttpsConnectProxy withCredentials(String user, String password) {
        String credentials = user + ":" + password;
        String authorization = "Basic " + Base64.getEncoder().encodeToString(credentials.getBytes(StandardCharsets.UTF_8));
        return new HttpsConnectProxy(host, port, authorization, headers);
    }

    /**
     * The user name of the Basic authorization, null without one
     */
    public String getUser() {
        if (authorization == null) {
            return null;
        }
        String credentials = new String(Base64.getDecoder().decode(authorization.substring("Basic ".length())), StandardCharsets.UTF_8);
        return credentials.substring(0, credentials.indexOf(':'));
    }

    /**
     * The password of the Basic authorization, null without one
     */
    public String getPassword() {
        if (authorization == null) {
            return null;
        }
        String credentials = new String(Base64.getDecoder().decode(authorization.substring("Basic ".length())), StandardCharsets.UTF_8);
        return credentials.substring(credentials.indexOf(':') + 1);
    }

    public String getHost() {
        return host;
    }

    /**
     * Opens a tunnel to targetHost:targetPort: the socket returned carries the target's bytes
     *
     * @throws IOException with the proxy's answer when it is not 200, which is what a CONNECT that went through answers
     */
    public Socket connect(String targetHost, int targetPort, int timeout) throws IOException {
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(host, port), timeout);
            SSLSocket sslSocket = (SSLSocket) ((SSLSocketFactory) SSLSocketFactory.getDefault()).createSocket(socket, host, port, true);
            socket = sslSocket;
            sslSocket.startHandshake();
            String authority = targetHost + ":" + targetPort;
            StringBuilder request = new StringBuilder();
            request.append("CONNECT ").append(authority).append(" HTTP/1.1\r\n");
            request.append("Host: ").append(authority).append("\r\n");
            if (authorization != null) {
                request.append("Proxy-Authorization: ").append(authorization).append("\r\n");
            }
            for (Map.Entry<String, String> entry : headers.entrySet()) {
                request.append(entry.getKey()).append(": ").append(entry.getValue()).append("\r\n");
            }
            request.append("\r\n");
            OutputStream outputStream = socket.getOutputStream();
            outputStream.write(request.toString().getBytes(StandardCharsets.UTF_8));
            outputStream.flush();

            String head = readHead(socket.getInputStream());
            String statusLine = head.substring(0, head.indexOf("\r\n"));
            String status = statusLine.split(" ")[1];
            if (!"200".equals(status)) {
                throw new IOException("CONNECT " + authority + " via " + this + " failed: " + head.trim());
            }
            return socket;
        } catch (IOException | RuntimeException e) {
            socket.close();
            throw e;
        }
    }

    /**
     * The answer's head up to the empty line, read byte by byte so that nothing of the tunnel is taken
     */
    private static String readHead(InputStream inputStream) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream(256);
        int matched = 0;
        while (matched < 4) {
            int b = inputStream.read();
            if (b == -1) {
                throw new IOException("Proxy closed during the CONNECT answer: " + head.toString(StandardCharsets.UTF_8));
            }
            head.write(b);
            matched = b == (matched % 2 == 0 ? '\r' : '\n') ? matched + 1 : (b == '\r' ? 1 : 0);
        }
        return head.toString(StandardCharsets.UTF_8);
    }

    @Override
    public String toString() {
        return "https://" + (authorization == null ? "" : getUser() + "@") + host + ":" + port;
    }

}
