/*---------------------------------------------------------------------------*
 * Copyright (c) 2018 McAfee, LLC - All Rights Reserved.                     *
 *---------------------------------------------------------------------------*/

package com.opendxl.client.cli;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.apache.commons.lang3.StringUtils;
import org.apache.http.HttpHeaders;
import org.apache.http.HttpHost;
import org.apache.http.NameValuePair;
import org.apache.http.auth.AuthScope;
import org.apache.http.auth.UsernamePasswordCredentials;
import org.apache.http.client.CredentialsProvider;
import org.apache.http.client.config.CookieSpecs;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.client.methods.CloseableHttpResponse;
import org.apache.http.client.methods.HttpGet;
import org.apache.http.client.utils.URIBuilder;
import org.apache.http.config.Registry;
import org.apache.http.config.RegistryBuilder;
import org.apache.http.conn.HttpClientConnectionManager;
import org.apache.http.conn.routing.HttpRoutePlanner;
import org.apache.http.conn.socket.ConnectionSocketFactory;
import org.apache.http.conn.socket.PlainConnectionSocketFactory;
import org.apache.http.conn.ssl.DefaultHostnameVerifier;
import org.apache.http.conn.ssl.SSLConnectionSocketFactory;
import org.apache.http.impl.client.BasicCookieStore;
import org.apache.http.impl.client.BasicCredentialsProvider;
import org.apache.http.impl.client.BasicResponseHandler;
import org.apache.http.impl.client.CloseableHttpClient;
import org.apache.http.impl.client.HttpClients;
import org.apache.http.impl.client.LaxRedirectStrategy;
import org.apache.http.impl.conn.DefaultProxyRoutePlanner;
import org.apache.http.impl.conn.PoolingHttpClientConnectionManager;
import org.apache.http.ssl.SSLContexts;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLException;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509TrustManager;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.lang.invoke.MethodHandles;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.security.KeyManagementException;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.List;

/**
 * Helpers for making requests to a Management Service for CLI subcommands
 */
class ManagementService {

    /**
     * Colon delimiter use to delimit the response status and result of
     * invoking a command on the Management Service
     */
    private static final String COLON_DELIMITER = ":";

    /**
     * The OK response status from invoking a command on the Management Service
     */
    private static final String OK_STATUS = "OK";

    //
    // Connection management
    //
    /**
     * The default connection pool maximum total of connections
     */
    private static final int DEFAULT_CONN_POOL_MAX_TOTAL = 100;
    /**
     * The default connection pool maximum total of connections per route
     */
    private static final int DEFAULT_CONN_POOL_MAX_PER_ROUTE = 100;

    //
    // Timeouts
    //
    /**
     * The default initial connect timeout
     */
    private static final int DEFAULT_CONNECT_TIMEOUT = 5000;
    /**
     * The default connection request timeout
     */
    private static final int DEFAULT_CONNECT_REQUEST_TIMEOUT = 5000;
    /**
     * The default socket timeout
     */
    private static final int DEFAULT_SOCKET_TIMEOUT = 5000;

    //
    // TLS
    //
    /**
     * The supported TLS protocols to use
     */
    private static final String[] SUPPORTED_PROTOCOLS = new String[] {"TLSv1.2", "TLSv1.3"};

    /**
     * The logger
     */
    private static Logger logger = LogManager.getLogger(MethodHandles.lookup().lookupClass());

    /**
     * Management Service host (FQDN or IP address)
     */
    private String host;
    /**
     * Management Service port
     */
    private int port;
    /**
     * The user name to authenticating with the Management Service
     */
    private String userName;
    /**
     * The password to authenticating with the Management Service
     */
    private String password;
    /**
     * PEM CA certificates used to validate the Management Service's certificate ({@code null}: JVM trusted CAs)
     */
    private String caCertificatePems;
    /**
     * Whether validation of the Management Service's certificate is disabled
     */
    private boolean insecure;
    /**
     * The base URL for the Management Service
     */
    private String baseUrl;
    /**
     * The http client for making a request to the Management Service
     */
    private CloseableHttpClient httpClient;

    /**
     * Constructor for the ManagementService object
     *
     * @param host The hostname of the Management Service to run remote commands on
     * @param port The port of the desired Management Service
     * @param userName The username to run the remote commands as
     * @param password The password for the Management Service user
     * @param caCertificatePems One or more PEM CA certificates used to validate the Management Service's
     *                          certificate, or {@code null} to validate against the JVM's trusted CAs
     * @param insecure {@code true} to skip validation of the Management Service's certificate entirely
     * @throws CertificateException If there is an issue with the CA certificates
     * @throws NoSuchAlgorithmException If there is an issue creating the TLS context
     * @throws KeyStoreException If there is an issue creating the trust store
     * @throws KeyManagementException If there is an issue creating the TLS context
     * @throws IOException If there is an issue creating the trust store
     */
    ManagementService(String host, int port, String userName, String password, String caCertificatePems,
                      boolean insecure)
            throws CertificateException, NoSuchAlgorithmException, KeyStoreException, KeyManagementException,
            IOException {
        this.host = host;
        this.port = port;
        this.userName = userName;
        this.password = password;
        this.caCertificatePems = caCertificatePems;
        this.insecure = insecure;
        final String urlHost = (this.host != null && this.host.contains(":") && !this.host.startsWith("["))
                ? "[" + this.host + "]"
                : this.host;
        this.baseUrl = "https://" + urlHost + ":" + this.port + "/remote";

        // Create the http client
        this.httpClient = createTlsHttpClient();
    }

    /**
     * Creates and returns a new HTTP client (TLS)
     *
     * @return A newly created HTTP client (TLS)
     */
    private CloseableHttpClient createTlsHttpClient() throws NoSuchAlgorithmException, CertificateException,
            KeyStoreException, IOException, KeyManagementException {
        // null: the JVM's default trust store
        TrustManager[] tm = null;
        boolean hostNameValidation = true;

        if (this.insecure) {
            logger.warn("Certificate validation for the management server is disabled (--insecure)");
            hostNameValidation = false;
            tm = new TrustManager[] {
                    new X509TrustManager() {
                        public void checkClientTrusted(
                                final X509Certificate[] chain, final String authType) throws CertificateException {
                        }

                        public void checkServerTrusted(
                                final X509Certificate[] chain, final String authType) throws CertificateException {
                        }

                        public X509Certificate[] getAcceptedIssuers() {
                            return null;
                        }
                    }
            };
        } else if (StringUtils.isNotBlank(this.caCertificatePems)) {
            // Trust certificates signed by the CA(s) the user named explicitly
            final TrustManagerFactory tmf =
                    TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(createKeystore(this.caCertificatePems));
            tm = tmf.getTrustManagers();
        }

        final SSLContext sslcontext = SSLContexts.createDefault();
        sslcontext.init(null, tm, null);

        // Only enable the supported protocols that the runtime knows (TLSv1.3 requires Java 8u261 or later)
        final List<String> protocols = new ArrayList<>(Arrays.asList(SUPPORTED_PROTOCOLS));
        protocols.retainAll(Arrays.asList(sslcontext.getSupportedSSLParameters().getProtocols()));
        final String[] enabledProtocols = protocols.toArray(new String[0]);

        SSLConnectionSocketFactory socketFactory;
        if (hostNameValidation) {
            socketFactory =
                    new SSLConnectionSocketFactory(
                            sslcontext, enabledProtocols, null, new DefaultHostnameVerifier());
        } else {
            // Disable hostname verification
            socketFactory =
                    new SSLConnectionSocketFactory(
                            sslcontext, enabledProtocols, null,
                            (hostName, session) -> true
                    );
        }

        return HttpClients.custom()
            .setDefaultRequestConfig(createRequestConfig())
            .setConnectionManager(createConnectionManager(socketFactory))
            .setDefaultCookieStore(new BasicCookieStore())
            .setRedirectStrategy(new LaxRedirectStrategy())
            .setRoutePlanner(createRoutePlanner())
            .setDefaultCredentialsProvider(createCredentialsProvider())
            .build();
    }

    /**
     * Creates and returns a {@link HttpRoutePlanner} based on the standard Java system properties for https proxy
     * information
     *
     * @return A {@link HttpRoutePlanner} based on the standard Java system properties for https proxy
     * information
     */
    private HttpRoutePlanner createRoutePlanner() {
        DefaultProxyRoutePlanner routePlanner = null;
        String httpsProxyHost = System.getProperty("https.proxyHost", "");
        int httpsProxyPort = Integer.parseInt(System.getProperty("https.proxyPort", "0"));
        if (StringUtils.isNotBlank(httpsProxyHost)) {
            HttpHost proxy = new HttpHost(httpsProxyHost, httpsProxyPort);
            routePlanner = new DefaultProxyRoutePlanner(proxy);
        }
        return routePlanner;
    }

    /**
     * Creates and returns a {@link CredentialsProvider} based on the specified descriptor properties
     *
     * @return A {@link CredentialsProvider} based on the specified descriptor properties
     */
    private CredentialsProvider createCredentialsProvider() {
        CredentialsProvider credsProvider = new BasicCredentialsProvider();

        String httpsProxyHost = System.getProperty("https.proxyHost", "");
        int httpsProxyPort = Integer.parseInt(System.getProperty("https.proxyPort", "0"));
        String httpsProxyUser = System.getProperty("https.proxyUser", "");
        String httpsProxyPassword = System.getProperty("https.proxyPassword", "");

        if (StringUtils.isNotBlank(httpsProxyHost)) {
            // if an HTTP proxy username has been provided add credentials for the HTTP proxy
            if (StringUtils.isNotBlank(httpsProxyUser)) {
                credsProvider.setCredentials(
                    new AuthScope(httpsProxyHost, httpsProxyPort),
                    new UsernamePasswordCredentials(httpsProxyUser, httpsProxyPassword));
            }
        }
        return credsProvider;
    }

    /**
     * Creates a KeyStore for use with the HttpClient
     *
     * @param caChainPems the pems to be added in a single string format
     * @return The KeyStore
     * @throws KeyStoreException        If there is an error creating a key store from the certificates in the
     *                                  trust store file
     * @throws CertificateException     If there is an error creating a certificatefrom the certificates in the
     *                                  trust store file
     * @throws NoSuchAlgorithmException If there is an error creating a certificate factory
     * @throws IOException              If there is an error creating a key store from the certificates in
     *                                  the trust store file
     */
    private KeyStore createKeystore(String caChainPems) throws KeyStoreException, CertificateException,
            NoSuchAlgorithmException, IOException {
        final KeyStore clientKeyStore = KeyStore.getInstance(KeyStore.getDefaultType());
        clientKeyStore.load(null, null);

        final CertificateFactory certFactory = CertificateFactory.getInstance("X.509");

        final Collection<? extends Certificate> chain =
                certFactory.generateCertificates(
                        new ByteArrayInputStream(caChainPems.getBytes(StandardCharsets.UTF_8)));

        int certNumber = 0;
        for (Certificate caCert : chain) {
            clientKeyStore.setCertificateEntry(Integer.toString(certNumber), caCert);
            certNumber++;
        }

        return clientKeyStore;
    }

    /**
     * Creates and returns a {@link RequestConfig}
     *
     * @return A {@link RequestConfig} based on the specified descriptor properties
     */
    private RequestConfig createRequestConfig() {
        final RequestConfig.Builder builder = RequestConfig.custom();
        builder.setConnectTimeout(DEFAULT_CONNECT_TIMEOUT);
        builder.setConnectionRequestTimeout(DEFAULT_CONNECT_REQUEST_TIMEOUT);
        builder.setSocketTimeout(DEFAULT_SOCKET_TIMEOUT);
        builder.setCookieSpec(CookieSpecs.STANDARD);

        return builder.build();
    }

    /**
     * Creates and returns a {@link HttpClientConnectionManager}
     *
     * @param socketFactory The socket factory for TLS. pass null for non-TLS
     * @return A {@link HttpClientConnectionManager} based on the specified descriptor properties
     */
    private HttpClientConnectionManager createConnectionManager(SSLConnectionSocketFactory socketFactory) {
        final PoolingHttpClientConnectionManager cm;
        if (socketFactory != null) {
            Registry<ConnectionSocketFactory> socketFactoryRegistry =
                    RegistryBuilder.<ConnectionSocketFactory>create()
                            .register("https", socketFactory)
                            .register("http", PlainConnectionSocketFactory.INSTANCE)
                            .build();
            cm = new PoolingHttpClientConnectionManager(socketFactoryRegistry);
        } else {
            cm = new PoolingHttpClientConnectionManager();
        }
        cm.setMaxTotal(DEFAULT_CONN_POOL_MAX_TOTAL);
        cm.setDefaultMaxPerRoute(DEFAULT_CONN_POOL_MAX_PER_ROUTE);
        return cm;
    }

    /**
     * Invoke the input command name on the Management Service via an HTTPS request and return the response
     * string.
     *
     * @param commandName The command name to be invoked on the Management Service
     * @param parameters  A list of parameters to pass to the command to be invoked on the Management Services
     * @return The response string from invoking the command on the Management Service
     * @throws URISyntaxException If there is an issue creating the Management Service URL with the input command name
     * @throws IOException        If the response from invoked command is invalid
     */
    String invokeCommand(String commandName, List<NameValuePair> parameters)
            throws URISyntaxException,
            IOException {
        HttpGet request = new HttpGet(this.baseUrl + "/" + commandName);
        URIBuilder uriBuilder = new URIBuilder(request.getURI());
        if (parameters != null && !parameters.isEmpty()) {
            uriBuilder.addParameters(parameters);
        }
        URI uri = uriBuilder.build();
        request.setURI(uri);

        String credentials = Base64.getEncoder().encodeToString(
                (this.userName + ":" + this.password).getBytes(StandardCharsets.UTF_8));
        request.setHeader(HttpHeaders.AUTHORIZATION, "Basic " + credentials);

        // Send the request
        final CloseableHttpResponse response;
        try {
            response = this.httpClient.execute(request);
        } catch (SSLException ex) {
            throw new IOException(tlsFailureMessage(ex), ex);
        }
        try (CloseableHttpResponse closingResponse = response) {
            final int httpStatus = closingResponse.getStatusLine().getStatusCode();
            if (httpStatus < 200 || httpStatus >= 300) {
                throw new IOException("HTTP Request failed: " + closingResponse.getStatusLine().toString());
            }

            String httpResponseBody = new BasicResponseHandler().handleResponse(closingResponse);

            final int colonDelimiterLocation = httpResponseBody.indexOf(COLON_DELIMITER);
            if (colonDelimiterLocation == -1) {
                throw new IOException("Did not find ':' status delimiter in response body");
            }
            final String status = httpResponseBody.substring(0, colonDelimiterLocation);
            final String responseDetail = httpResponseBody.substring(colonDelimiterLocation + 1).trim();

            if (!OK_STATUS.equals(status)) {
                throw new IOException(String.format("Request to %s failed with status: %d. Message: %s",
                        this.baseUrl + "/" + commandName, httpStatus, responseDetail));
            }

            if (responseDetail.startsWith("\"") && responseDetail.endsWith("\"")) {
                return new ObjectMapper().readValue(responseDetail, String.class);
            } else {
                return responseDetail;
            }
        }
    }

    /**
     * Build the message for a failed TLS handshake with the Management Service, including what the user can do
     * about it.
     *
     * @param error The error raised by the HTTP client
     * @return The message
     */
    private String tlsFailureMessage(SSLException error) {
        final StringBuilder message = new StringBuilder(String.format(
                "TLS handshake with the management server %s:%d failed: %s.", this.host, this.port,
                error.getMessage()));
        if (StringUtils.isBlank(this.caCertificatePems)) {
            message.append(" The server certificate is not trusted by the JVM's CAs. If the server uses a")
                    .append(" certificate from a private CA (for example the ePO server CA), pass that CA's PEM")
                    .append(" file with -e/--truststore. --insecure disables validation entirely.");
        } else {
            message.append(" The server certificate could not be validated against the truststore given with -e.")
                    .append(" Make sure the file contains the CA that issued the server certificate and that the")
                    .append(" host name used matches the certificate (an IP address usually does not).");
        }
        return message.toString();
    }

}
