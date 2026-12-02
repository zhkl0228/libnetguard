package com.github.netguard.vpn;

import com.github.netguard.vpn.tcp.CustomHandler;
import com.github.netguard.vpn.tcp.ForwardHandler;
import com.github.netguard.vpn.tcp.HttpsConnectProxy;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import java.net.InetSocketAddress;
import java.net.Proxy;
import java.security.KeyManagementException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.X509Certificate;

public class AcceptTcpResult {

    public static class AcceptResultBuilder {
        private final AllowRule rule;
        AcceptResultBuilder(AllowRule rule) {
            this.rule = rule;
        }
        private Proxy proxy = Proxy.NO_PROXY;
        public AcceptResultBuilder enableSocksProxy(String socksHost, int socksPort) {
            return enableSocksProxyV5(socksHost, socksPort, null);
        }
        public AcceptResultBuilder enableSocksProxyV5(String socksHost, int socksPort, String remoteHost) {
            return enableSocksProxyV5(new InetSocketAddress(socksHost, socksPort), remoteHost);
        }
        public AcceptResultBuilder enableSocksProxyV5(InetSocketAddress address, String remoteHost) {
            return enableSocksProxyV5(new Proxy(Proxy.Type.SOCKS, address), remoteHost);
        }
        public AcceptResultBuilder enableSocksProxyV5(Proxy proxy, String remoteHost) {
            if (proxy.type() == Proxy.Type.HTTP) {
                throw new IllegalArgumentException("HTTP proxy type not supported");
            }
            this.proxy = proxy;
            return setRedirectHost(remoteHost);
        }
        private HttpsConnectProxy connectProxy;
        /**
         * Goes out through an HTTPS proxy with CONNECT, to remoteHost by name when given (else the redirect or
         * original address)
         */
        public AcceptResultBuilder enableHttpsConnectProxy(HttpsConnectProxy connectProxy, String remoteHost) {
            this.connectProxy = connectProxy;
            return setRedirectHost(remoteHost);
        }
        private String redirectAddress;
        private int redirectPort;
        @SuppressWarnings("unused")
        public AcceptResultBuilder redirectAddress(String ip, int port) {
            this.redirectAddress = ip;
            this.redirectPort = port;
            return this;
        }
        private SSLContext sslContext;
        public AcceptResultBuilder configClientSSLContext(SSLContext context) {
            this.sslContext = context;
            return this;
        }
        private String redirectHost;
        public AcceptResultBuilder setRedirectHost(String redirectHost) {
            this.redirectHost = redirectHost;
            return this;
        }
        public AcceptTcpResult build() {
            return build(null);
        }
        public AcceptTcpResult build(String redirectHost) {
            return new AcceptTcpResult(rule, proxy, connectProxy, redirectAddress, redirectPort,
                    redirectHost == null ? this.redirectHost : redirectHost, sslContext,
                    needPrologueCount, customHandler, forwardHandler);
        }
        private int needPrologueCount;
        public AcceptResultBuilder setNeedPrologueCount(int needPrologueCount) {
            this.needPrologueCount = needPrologueCount;
            return this;
        }
        private CustomHandler customHandler;
        public AcceptResultBuilder setCustomHandler(CustomHandler customHandler) {
            this.customHandler = customHandler;
            return this;
        }
        private ForwardHandler forwardHandler;
        public AcceptResultBuilder setForwardHandler(ForwardHandler forwardHandler) {
            this.forwardHandler = forwardHandler;
            return this;
        }
    }

    @SuppressWarnings("unused")
    public static AcceptTcpResult disableConnect() {
        return AcceptTcpResult.builder(AllowRule.DISCONNECT).build();
    }

    public static AcceptResultBuilder builder(AllowRule rule) {
        return new AcceptResultBuilder(rule);
    }

    private final AllowRule rule;
    private final Proxy socketProxy;
    private final HttpsConnectProxy connectProxy;
    private final String redirectAddress;
    private final int redirectPort;
    private final String redirectHost;
    private final SSLContext context;
    public final int needPrologueCount;
    public final CustomHandler customHandler;
    public final ForwardHandler forwardHandler;

    private AcceptTcpResult(AllowRule rule, Proxy socketProxy, HttpsConnectProxy connectProxy, String redirectAddress, int redirectPort, String redirectHost,
                            SSLContext context, int needPrologueCount, CustomHandler customHandler, ForwardHandler forwardHandler) {
        this.rule = rule;
        this.socketProxy = socketProxy;
        this.connectProxy = connectProxy;
        this.redirectAddress = redirectAddress;
        this.redirectPort = redirectPort;
        this.redirectHost = redirectHost;
        this.context = context;
        this.needPrologueCount = rule == AllowRule.__READ_MORE_PROLOGUE ? needPrologueCount : 0;
        this.customHandler = rule == AllowRule.__CUSTOM_HANDLE ? customHandler : null;
        this.forwardHandler = forwardHandler;
    }

    public AllowRule getRule() {
        return rule;
    }

    public Proxy getSocketProxy() {
        return socketProxy;
    }

    /**
     * The HTTPS proxy to go out through with CONNECT, null for none
     */
    public HttpsConnectProxy getConnectProxy() {
        return connectProxy;
    }

    public String getRedirectAddress() {
        return redirectAddress;
    }

    public int getRedirectPort() {
        return redirectPort;
    }

    public String getRedirectHost() {
        return redirectHost;
    }

    public static SSLContext newSSLContext(AcceptTcpResult result) {
        if (result != null && result.context != null) {
            return result.context;
        } else {
            try {
                SSLContext context = SSLContext.getInstance("TLSv1.2");
                context.init(null, new TrustManager[]{new X509TrustManager() {
                    public void checkClientTrusted(X509Certificate[] chain, String authType) {}
                    public void checkServerTrusted(X509Certificate[] chain, String authType) {}
                    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
                }}, null);
                return context;
            } catch (NoSuchAlgorithmException | KeyManagementException e) {
                throw new IllegalStateException("newSSLContext", e);
            }
        }
    }

}
