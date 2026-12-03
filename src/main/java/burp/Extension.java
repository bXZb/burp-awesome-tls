package burp;

import burp.api.montoya.BurpExtension;
import burp.api.montoya.MontoyaApi;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.handler.HttpHandler;
import burp.api.montoya.http.handler.HttpRequestToBeSent;
import burp.api.montoya.http.handler.HttpResponseReceived;
import burp.api.montoya.http.handler.RequestToBeSentAction;
import burp.api.montoya.http.handler.ResponseReceivedAction;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.google.gson.Gson;

import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Objects;

public class Extension implements BurpExtension {
    private MontoyaApi api;
    private Gson gson;
    private Settings settings;

    private static final String HEADER_KEY = "Awesometlsconfig";

    @Override
    public void initialize(MontoyaApi api) {
        this.api = api;
        this.gson = new Gson();
        this.settings = new Settings(api);

        api.extension().setName("Awesome TLS");
        api.extension().registerUnloadingHandler(() -> {
            var err = ServerLibrary.INSTANCE.StopServer();
            if (!err.isEmpty()) {
                api.logging().logToError(err);
            }
        });
        api.userInterface().registerSuiteTab("Awesome TLS", new SettingsTab(settings).getUI());

        // An HttpHandler covers every tool, not just the Proxy. Registering the proxy
        // handler instead left Repeater, Intruder and the Scanner talking to the target
        // with Burp's own TLS stack, so their requests carried the JDK fingerprint.
        api.http().registerHttpHandler(new HttpHandler() {
            @Override
            public RequestToBeSentAction handleHttpRequestToBeSent(HttpRequestToBeSent request) {
                return processHttpRequest(request);
            }

            @Override
            public ResponseReceivedAction handleHttpResponseReceived(HttpResponseReceived response) {
                return ResponseReceivedAction.continueWith(response);
            }
        });

        new Thread(() -> {
            var err = ServerLibrary.INSTANCE.StartServer(
                    settings.getSpoofProxyAddress(),
                    settings.getUseInterceptedFingerprint() ? settings.getInterceptProxyAddress() : "",
                    settings.getBurpProxyAddress());
            if (!err.isEmpty()) {
                api.logging().logToError(err);
                var isGraceful = err.contains("Server stopped") || err.contains("address already in use");
                if (!isGraceful) {
                    api.extension().unload(); // fatal error; disable the extension
                }
            }
        }).start();
    }

    private RequestToBeSentAction processHttpRequest(HttpRequest request) {
        try {
            var requestURL = new URI(request.url()).toURL();

            if (requestURL.getHost().equals("awesome-tls-error")) {
                throw new Error(new String(request.body().getBytes(), StandardCharsets.UTF_8));
            }

            // Requests that already point at the spoof server must be left alone. The
            // Scanner replays proxy history entries that this extension produced, and a
            // second pass would stack another configuration header on top.
            var spoofURL = new URI("https://" + settings.getSpoofProxyAddress()).toURL();
            if (Objects.equals(requestURL.getHost(), spoofURL.getHost())
                    && requestURL.getPort() == spoofURL.getPort()) {
                return RequestToBeSentAction.continueWith(request);
            }

            var headerOrder = new String[request.headers().size()];
            for (var i = 0; i < request.headers().size(); i++) {
                headerOrder[i] = request.headers().get(i).name();
            }

            var goConfigJSON = gson.toJson(buildTransportConfig(settings, requestURL, headerOrder));
            var httpService = HttpService.httpService(
                    spoofURL.getHost(),
                    spoofURL.getPort(),
                    Objects.equals(spoofURL.getProtocol(), "https"));
            var nextRequest = request.withService(httpService).withAddedHeader(HEADER_KEY, goConfigJSON);

            return RequestToBeSentAction.continueWith(nextRequest);
        } catch (Error e) {
            throw e;
        } catch (Exception e) {
            api.logging().logToError("Http request error: " + e);
            return RequestToBeSentAction.continueWith(request);
        }
    }

    static TransportConfig buildTransportConfig(Settings settings, URL requestURL, String[] headerOrder) {
        var transportConfig = settings.toTransportConfig();
        transportConfig.Host = requestURL.getPort() == -1 ? requestURL.getHost() : requestURL.getHost() + ":" + requestURL.getPort();
        transportConfig.Scheme = requestURL.getProtocol();
        transportConfig.HeaderOrder = headerOrder;
        return transportConfig;
    }
}
