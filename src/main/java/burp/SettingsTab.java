package burp;

import com.google.gson.Gson;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.swing.*;
import javax.swing.border.EmptyBorder;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import java.awt.*;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

public class SettingsTab {
    private static final DateTimeFormatter CLOCK = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final Pattern JA3_PATTERN = Pattern.compile("\"ja3_hash\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern JA4_PATTERN = Pattern.compile("\"ja4\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern DIGITS = Pattern.compile("\\d+");
    private static final Color SUCCESS = new Color(0x2E7D32);
    private static final Color WARNING = new Color(0xB26A00);
    private static final Color DANGER = new Color(0xC62828);

    private static final String PROXY_NONE = "None";

    private final Settings settings;
    private final JTabbedPane tabbedPane = new JTabbedPane();
    private final Map<String, String> latestByFamily = new HashMap<>();

    private JComboBox<String> comboBoxFingerprint;
    private JLabel labelFingerprintWarning;
    private JLabel labelFingerprintHint;
    private JButton buttonTest;
    private JLabel labelTestResult;
    private JTextArea textAreaHexClientHello;
    private JLabel labelHexCount;
    private JLabel labelHexFingerprint;
    private JTextField textFieldSpoofProxyAddress;
    private JSpinner spinnerHttpTimeout;

    private JComboBox<String> comboBoxProxyScheme;
    private JLabel labelProxyWarning;
    private JPanel panelEndpoint;
    private JTextField textFieldProxyHost;
    private JSpinner spinnerProxyPort;
    private JLabel labelProxyReachability;
    private JCheckBox checkBoxProxyAuth;
    private JPanel panelAuthFields;
    private JTextField textFieldProxyUsername;
    private JPasswordField textFieldProxyPassword;

    private JLabel labelSettingsStatus;

    private JCheckBox checkBoxUseInterceptedFingerprint;
    private JTextField textFieldInterceptProxyAddress;
    private JTextField textFieldBurpProxyAddress;
    private JLabel labelBurpProxyState;
    private JLabel labelProxyState;
    private JLabel labelCaptureState;
    private JLabel labelCapturedFingerprint;
    private JLabel labelAdvancedStatus;

    private boolean nativeUnavailable;

    public SettingsTab(Settings settings) {
        this.settings = settings;

        tabbedPane.addTab("Settings", buildSettingsPanel());
        tabbedPane.addTab("Advanced", buildAdvancedPanel());
        tabbedPane.addChangeListener(e -> {
            if (tabbedPane.getSelectedIndex() == 1) {
                refreshStatus();
            }
        });

        load();
        refreshStatus();
    }

    public JComponent getUI() {
        return tabbedPane;
    }

    private JPanel buildSettingsPanel() {
        var form = new Form();

        form.section("Fingerprint");
        form.caption("Profile");
        comboBoxFingerprint = new JComboBox<>();
        comboBoxFingerprint.setToolTipText("TLS fingerprint to impersonate. Ignored when a custom ClientHello is set below.");
        comboBoxFingerprint.addActionListener(e -> updateFingerprintHint());
        buttonTest = new JButton("Test");
        buttonTest.setToolTipText("Send a request through the configured pipeline and report the resulting JA3 and JA4.");
        buttonTest.addActionListener(e -> runTest());

        var fingerprintRow = new JPanel(new BorderLayout(6, 0));
        fingerprintRow.setOpaque(false);
        fingerprintRow.add(comboBoxFingerprint, BorderLayout.CENTER);
        fingerprintRow.add(buttonTest, BorderLayout.EAST);
        form.field(fingerprintRow);

        labelFingerprintWarning = smallLabel();
        form.field(labelFingerprintWarning);

        labelFingerprintHint = smallLabel();
        form.field(labelFingerprintHint);

        labelTestResult = new JLabel(" ");
        labelTestResult.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        form.field(labelTestResult);

        form.caption("Custom ClientHello (hex) - overrides the fingerprint above");
        textAreaHexClientHello = new JTextArea(4, 40);
        textAreaHexClientHello.setLineWrap(true);
        textAreaHexClientHello.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        textAreaHexClientHello.setToolTipText("Optional raw ClientHello as a hex stream. When set, it overrides the profile above.");
        textAreaHexClientHello.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                updateHexCount();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                updateHexCount();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                updateHexCount();
            }
        });

        var hexScroll = new JScrollPane(textAreaHexClientHello);
        hexScroll.setPreferredSize(new Dimension(400, 88));
        form.field(hexScroll);

        var hexFooter = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        hexFooter.setOpaque(false);
        var buttonClearHex = new JButton("Clear");
        buttonClearHex.addActionListener(e -> textAreaHexClientHello.setText(""));
        hexFooter.add(buttonClearHex);
        labelHexCount = smallLabel();
        hexFooter.add(labelHexCount);
        form.field(hexFooter);

        labelHexFingerprint = smallLabel();
        labelHexFingerprint.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        form.field(labelHexFingerprint);

        form.section("Server");
        form.caption("Listen address (restart required)");
        textFieldSpoofProxyAddress = new JTextField();
        textFieldSpoofProxyAddress.setToolTipText("Local address the spoof proxy server listens on. Changing it requires reloading the extension.");
        form.field(textFieldSpoofProxyAddress);

        form.caption("HTTP timeout (seconds)");
        spinnerHttpTimeout = new JSpinner(new SpinnerNumberModel(30, 1, 600, 1));
        spinnerHttpTimeout.setToolTipText("How long a dial waits for the connection to complete.");
        alignLeft(spinnerHttpTimeout);
        form.field(spinnerHttpTimeout);

        form.section("Outbound");
        form.caption("Protocol");
        comboBoxProxyScheme = new JComboBox<>(new String[]{
                PROXY_NONE, "HTTP", "HTTPS", "SOCKS5", "SOCKS5h"
        });
        comboBoxProxyScheme.setToolTipText("How outbound connections reach the internet.");
        comboBoxProxyScheme.addActionListener(e -> updateProxyFields());
        form.field(comboBoxProxyScheme);

        labelProxyWarning = smallLabel();
        form.field(labelProxyWarning);

        textFieldProxyHost = new JTextField();
        textFieldProxyHost.setToolTipText("Hostname or IP of the upstream proxy, e.g. 127.0.0.1");
        spinnerProxyPort = new JSpinner(new SpinnerNumberModel(1080, 1, 65535, 1));
        spinnerProxyPort.setPreferredSize(new Dimension(84, spinnerProxyPort.getPreferredSize().height));
        alignLeft(spinnerProxyPort);

        var endpointRow = new JPanel(new BorderLayout(6, 0));
        endpointRow.setOpaque(false);
        endpointRow.add(textFieldProxyHost, BorderLayout.CENTER);
        var portRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 0));
        portRow.setOpaque(false);
        portRow.add(new JLabel(":"));
        portRow.add(spinnerProxyPort);
        endpointRow.add(portRow, BorderLayout.EAST);

        checkBoxProxyAuth = new JCheckBox("Proxy requires authentication");
        checkBoxProxyAuth.setToolTipText("Send a username and password to the proxy. Unchecked means no credentials, whatever the fields below contain.");
        checkBoxProxyAuth.addActionListener(e -> updateProxyFields());

        textFieldProxyUsername = new JTextField();
        textFieldProxyPassword = new JPasswordField();

        panelAuthFields = new JPanel(new GridBagLayout());
        panelAuthFields.setOpaque(false);
        addStacked(panelAuthFields, captionLabel("Username"), 2);
        addStacked(panelAuthFields, textFieldProxyUsername, 6);
        addStacked(panelAuthFields, captionLabel("Password"), 2);
        addStacked(panelAuthFields, textFieldProxyPassword, 0);

        labelProxyReachability = smallLabel();
        panelEndpoint = new JPanel(new GridBagLayout());
        panelEndpoint.setOpaque(false);
        addStacked(panelEndpoint, captionLabel("Proxy address"), 2);
        addStacked(panelEndpoint, endpointRow, 2);
        addStacked(panelEndpoint, labelProxyReachability, 6);
        addStacked(panelEndpoint, checkBoxProxyAuth, 6);
        addStacked(panelEndpoint, panelAuthFields, 0);
        form.field(panelEndpoint);

        form.section(" ");
        var saveRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        saveRow.setOpaque(false);
        var buttonSave = new JButton("Save");
        buttonSave.addActionListener(e -> saveAll());
        saveRow.add(buttonSave);
        labelSettingsStatus = smallLabel();
        saveRow.add(labelSettingsStatus);
        form.field(saveRow);

        return form.build();
    }

    private JPanel buildAdvancedPanel() {
        var form = new Form();

        form.section("Intercepted fingerprint");
        checkBoxUseInterceptedFingerprint = new JCheckBox("Use intercepted TLS fingerprint");
        checkBoxUseInterceptedFingerprint.setToolTipText("Capture the ClientHello of whatever browser connects to the intercept proxy and replay it outbound.");
        form.field(checkBoxUseInterceptedFingerprint);

        form.caption("Intercept proxy address (restart required)");
        textFieldInterceptProxyAddress = new JTextField();
        textFieldInterceptProxyAddress.setToolTipText("Local address the intercept relay listens on. Point your browser's proxy here so its ClientHello can be captured.");
        form.field(textFieldInterceptProxyAddress);

        form.caption("Burp proxy address");
        textFieldBurpProxyAddress = new JTextField();
        textFieldBurpProxyAddress.setToolTipText("Address of Burp's own proxy listener, which the relay forwards to. The Extensions API cannot list listeners, so this is filled in by hand.");
        form.field(textFieldBurpProxyAddress);

        labelBurpProxyState = smallLabel();
        form.field(labelBurpProxyState);

        form.section("Status");
        labelProxyState = smallLabel();
        form.field(labelProxyState);
        labelCaptureState = smallLabel();
        form.field(labelCaptureState);
        labelCapturedFingerprint = smallLabel();
        labelCapturedFingerprint.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        form.field(labelCapturedFingerprint);

        form.section(" ");
        var saveRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        saveRow.setOpaque(false);
        var buttonSave = new JButton("Save");
        buttonSave.addActionListener(e -> saveAll());
        var buttonRefresh = new JButton("Refresh");
        buttonRefresh.addActionListener(e -> refreshStatus());
        saveRow.add(buttonSave);
        saveRow.add(buttonRefresh);
        labelAdvancedStatus = smallLabel();
        saveRow.add(labelAdvancedStatus);
        form.field(saveRow);

        return form.build();
    }

    private void load() {
        textFieldSpoofProxyAddress.setText(settings.getSpoofProxyAddress());
        textAreaHexClientHello.setText(settings.getHexClientHello());
        spinnerHttpTimeout.setValue(settings.getHttpTimeout());
        textFieldInterceptProxyAddress.setText(settings.getInterceptProxyAddress());
        textFieldBurpProxyAddress.setText(settings.getBurpProxyAddress());
        checkBoxUseInterceptedFingerprint.setSelected(settings.getUseInterceptedFingerprint());

        populateFingerprints();
        selectFingerprint(settings.getFingerprint());
        updateFingerprintHint();
        loadProxyUrl(settings.getExternalProxyUrl());
        updateProxyFields();
        updateHexCount();
    }

    private void populateFingerprints() {
        String[] fingerprints;
        try {
            fingerprints = settings.getFingerprints();
        } catch (Throwable t) {
            // The native library is missing or failed to load. Keep the tab usable and say
            // why, instead of letting the whole extension fail to load with a stack trace.
            fingerprints = new String[]{"default"};
            nativeUnavailable = true;
            labelFingerprintWarning.setText("Native library unavailable: " + t);
            labelFingerprintWarning.setForeground(DANGER);
        }
        computeLatestProfiles(fingerprints);
        comboBoxFingerprint.setModel(new DefaultComboBoxModel<>(fingerprints));
    }

    private void selectFingerprint(String saved) {
        var model = comboBoxFingerprint.getModel();
        for (int i = 0; i < model.getSize(); i++) {
            if (model.getElementAt(i).equals(saved)) {
                comboBoxFingerprint.setSelectedIndex(i);
                return;
            }
        }

        // Profiles get renamed between releases (chrome_120 -> chrome_133). Keeping the
        // stale value silently means every request fails later with an opaque error.
        comboBoxFingerprint.setSelectedItem("default");
        if (nativeUnavailable) {
            return;
        }
        labelFingerprintWarning.setText("Saved profile \"" + saved + "\" is no longer available, using default.");
        labelFingerprintWarning.setForeground(WARNING);
    }

    private void computeLatestProfiles(String[] profiles) {
        latestByFamily.clear();
        for (var profile : profiles) {
            var version = versionOf(profile);
            if (version.isEmpty()) {
                continue;
            }
            var family = familyOf(profile);
            var current = latestByFamily.get(family);
            if (current == null || compareVersions(version, versionOf(current)) > 0) {
                latestByFamily.put(family, profile);
            }
        }
    }

    private void updateFingerprintHint() {
        if (labelFingerprintHint == null) {
            return;
        }

        var selected = (String) comboBoxFingerprint.getSelectedItem();
        var latest = latestByFamily.get(familyOf(selected));
        if (latest == null) {
            labelFingerprintHint.setText(" ");
            return;
        }

        if (latest.equals(selected)) {
            labelFingerprintHint.setText("newest of its family");
            labelFingerprintHint.setForeground(SUCCESS);
        } else {
            labelFingerprintHint.setText("older than " + latest);
            labelFingerprintHint.setForeground(WARNING);
        }
    }

    private void updateHexCount() {
        if (labelHexCount == null || labelHexFingerprint == null) {
            return;
        }
        var text = textAreaHexClientHello.getText().trim();
        labelHexCount.setText(text.isEmpty() ? "empty" : text.length() + " characters");
        labelHexFingerprint.setText(describeFingerprint(text, false));
    }

    /**
     * Derives JA3 and JA4 from a hex ClientHello locally. No network request, no
     * dependency on tls.peet.ws being reachable.
     */
    private static String describeFingerprint(String hexText, boolean reportErrors) {
        if (hexText == null || hexText.isBlank()) {
            return " ";
        }
        try {
            var compact = hexText.replaceAll("\\s", "");
            var fingerprint = ClientHelloFingerprint.parse(java.util.HexFormat.of().parseHex(compact));
            return "ja3 " + fingerprint.ja3() + "    ja4 " + fingerprint.ja4();
        } catch (RuntimeException e) {
            return reportErrors ? "cannot parse ClientHello: " + e.getMessage() : " ";
        }
    }

    private void updateProxyFields() {
        if (panelEndpoint == null) {
            return;
        }

        var enabled = !selectedProxyScheme().isEmpty();
        panelEndpoint.setVisible(enabled);
        if (panelAuthFields != null) {
            panelAuthFields.setVisible(enabled && checkBoxProxyAuth.isSelected());
        }

        var parent = panelEndpoint.getParent();
        if (parent != null) {
            parent.revalidate();
            parent.repaint();
        }
    }

    private String selectedProxyScheme() {
        var selected = (String) comboBoxProxyScheme.getSelectedItem();
        if (selected == null) {
            return "";
        }
        return switch (selected) {
            case "HTTP" -> "http";
            case "HTTPS" -> "https";
            case "SOCKS5" -> "socks5";
            case "SOCKS5h" -> "socks5h";
            default -> "";
        };
    }

    private void loadProxyUrl(String url) {
        checkBoxProxyAuth.setSelected(false);
        textFieldProxyUsername.setText("");
        textFieldProxyPassword.setText("");
        labelProxyWarning.setText(" ");

        if (url == null || url.isBlank()) {
            comboBoxProxyScheme.setSelectedItem(PROXY_NONE);
            textFieldProxyHost.setText("127.0.0.1");
            spinnerProxyPort.setValue(1080);
            return;
        }

        try {
            var uri = new URI(url.trim());
            var scheme = uri.getScheme() == null ? "" : uri.getScheme().toLowerCase(Locale.ROOT);
            var display = switch (scheme) {
                case "http" -> "HTTP";
                case "https" -> "HTTPS";
                case "socks5" -> "SOCKS5";
                case "socks5h" -> "SOCKS5h";
                default -> null;
            };

            if (display == null || uri.getHost() == null || uri.getPort() <= 0) {
                rejectProxyUrl(url);
                return;
            }

            comboBoxProxyScheme.setSelectedItem(display);
            textFieldProxyHost.setText(uri.getHost());
            spinnerProxyPort.setValue(uri.getPort());

            var userInfo = uri.getUserInfo();
            if (userInfo != null && !userInfo.isEmpty()) {
                checkBoxProxyAuth.setSelected(true);
                var separator = userInfo.indexOf(':');
                if (separator < 0) {
                    textFieldProxyUsername.setText(decodeUserInfo(userInfo));
                } else {
                    textFieldProxyUsername.setText(decodeUserInfo(userInfo.substring(0, separator)));
                    textFieldProxyPassword.setText(decodeUserInfo(userInfo.substring(separator + 1)));
                }
            }
        } catch (URISyntaxException e) {
            rejectProxyUrl(url);
        }
    }

    private void rejectProxyUrl(String url) {
        comboBoxProxyScheme.setSelectedItem(PROXY_NONE);
        labelProxyWarning.setText("Saved proxy URL could not be read: " + url);
        labelProxyWarning.setForeground(WARNING);
    }

    private String composeProxyUrl() {
        var scheme = selectedProxyScheme();
        if (scheme.isEmpty()) {
            return "";
        }

        var host = textFieldProxyHost.getText().trim();
        if (host.isEmpty()) {
            return "";
        }

        var credentials = "";
        if (checkBoxProxyAuth.isSelected()) {
            var username = textFieldProxyUsername.getText().trim();
            if (!username.isEmpty()) {
                credentials = encodeUserInfo(username);
                var password = new String(textFieldProxyPassword.getPassword());
                if (!password.isEmpty()) {
                    credentials += ":" + encodeUserInfo(password);
                }
                credentials += "@";
            }
        }

        return scheme + "://" + credentials + host + ":" + spinnerProxyPort.getValue();
    }

    private static String encodeUserInfo(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    private static String decodeUserInfo(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return value;
        }
    }

    private void saveAll() {
        var fingerprint = (String) comboBoxFingerprint.getSelectedItem();

        settings.setSpoofProxyAddress(textFieldSpoofProxyAddress.getText().trim());
        settings.setFingerprint(fingerprint == null ? "default" : fingerprint);
        settings.setHexClientHello(textAreaHexClientHello.getText().trim());
        settings.setExternalProxyUrl(composeProxyUrl());
        settings.setHttpTimeout((int) spinnerHttpTimeout.getValue());
        settings.setInterceptProxyAddress(textFieldInterceptProxyAddress.getText().trim());
        settings.setBurpProxyAddress(textFieldBurpProxyAddress.getText().trim());
        settings.setUseInterceptedFingerprint(checkBoxUseInterceptedFingerprint.isSelected());

        showSaved(labelSettingsStatus);
        showSaved(labelAdvancedStatus);
        refreshStatus();
    }

    private void showSaved(JLabel label) {
        label.setText("Saved " + LocalTime.now().format(CLOCK));
        label.setForeground(SUCCESS);
    }

    private void refreshStatus() {
        if (labelProxyState == null) {
            return;
        }

        checkReachable(settings.getBurpProxyAddress(), labelBurpProxyState);

        var scheme = selectedProxyScheme();
        if (scheme.isEmpty()) {
            labelProxyReachability.setText(" ");
        } else {
            checkReachable(textFieldProxyHost.getText().trim() + ":" + spinnerProxyPort.getValue(), labelProxyReachability);
        }

        boolean running;
        int captured;
        String capturedHello;
        try {
            running = ServerLibrary.INSTANCE.IsInterceptProxyRunning() != 0;
            captured = ServerLibrary.INSTANCE.GetInterceptedClientHelloLength();
            capturedHello = ServerLibrary.INSTANCE.GetInterceptedClientHello();
        } catch (Throwable t) {
            labelProxyState.setText("Native library unavailable: " + t);
            labelProxyState.setForeground(DANGER);
            labelCaptureState.setText(" ");
            labelCapturedFingerprint.setText(" ");
            return;
        }

        if (running) {
            labelProxyState.setText("listening on " + settings.getInterceptProxyAddress());
            labelProxyState.setForeground(SUCCESS);
        } else {
            labelProxyState.setText("not listening");
            labelProxyState.setForeground(disabledColor());
        }

        if (captured > 0) {
            labelCaptureState.setText("captured ClientHello: " + captured + " hex characters");
            labelCapturedFingerprint.setText(describeFingerprint(capturedHello, true));
        } else {
            labelCaptureState.setText("captured ClientHello: none yet");
            labelCapturedFingerprint.setText(" ");
        }
    }

    private void checkReachable(String address, JLabel label) {
        if (label == null) {
            return;
        }
        if (parseAddress(address) == null) {
            label.setText("address not set");
            label.setForeground(disabledColor());
            return;
        }

        label.setText("checking...");
        label.setForeground(disabledColor());

        new Thread(() -> {
            var reachable = isReachable(address, 800);
            SwingUtilities.invokeLater(() -> {
                label.setText(reachable ? "reachable" : "not reachable");
                label.setForeground(reachable ? SUCCESS : DANGER);
            });
        }, "awesome-tls-reachability").start();
    }

    private static boolean isReachable(String address, int timeoutMillis) {
        var target = parseAddress(address);
        if (target == null) {
            return false;
        }
        try (var socket = new Socket()) {
            socket.connect(target, timeoutMillis);
            return true;
        } catch (IOException e) {
            return false;
        }
    }

    private static InetSocketAddress parseAddress(String address) {
        var text = address == null ? "" : address.trim();
        if (text.isEmpty()) {
            return null;
        }

        var separator = text.lastIndexOf(':');
        if (separator <= 0 || separator == text.length() - 1) {
            return null;
        }

        var host = text.substring(0, separator);
        if (host.startsWith("[") && host.endsWith("]")) {
            host = host.substring(1, host.length() - 1);
        }
        if (host.isEmpty()) {
            return null;
        }

        try {
            var port = Integer.parseInt(text.substring(separator + 1));
            if (port < 1 || port > 65535) {
                return null;
            }
            return new InetSocketAddress(host, port);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private void runTest() {
        buttonTest.setEnabled(false);
        labelTestResult.setForeground(UIManager.getColor("Label.foreground"));
        labelTestResult.setText("requesting...");

        new Thread(() -> {
            String result;
            Color color;
            try {
                result = testFingerprint();
                color = SUCCESS;
            } catch (Throwable t) {
                result = "failed: " + t.getMessage();
                color = DANGER;
            }

            var finalResult = result;
            var finalColor = color;
            SwingUtilities.invokeLater(() -> {
                labelTestResult.setText(finalResult);
                labelTestResult.setForeground(finalColor);
                buttonTest.setEnabled(true);
            });
        }, "awesome-tls-test").start();
    }

    private String testFingerprint() throws IOException, InterruptedException, GeneralSecurityException {
        var target = new URL("https://tls.peet.ws/api/all");
        var config = Extension.buildTransportConfig(settings, target, new String[0]);
        var spoofUri = URI.create("https://" + settings.getSpoofProxyAddress() + target.getPath());

        var client = HttpClient.newBuilder()
                .sslContext(trustAllContext())
                .connectTimeout(Duration.ofSeconds(settings.getHttpTimeout()))
                .build();
        var request = HttpRequest.newBuilder(spoofUri)
                .header("Awesometlsconfig", new Gson().toJson(config))
                .timeout(Duration.ofSeconds(settings.getHttpTimeout()))
                .GET()
                .build();
        var response = client.send(request, HttpResponse.BodyHandlers.ofString());

        if (response.statusCode() != 200) {
            return "HTTP " + response.statusCode() + ": " + abbreviate(response.body());
        }

        var ja3 = firstMatch(JA3_PATTERN, response.body());
        var ja4 = firstMatch(JA4_PATTERN, response.body());
        if (ja3 == null && ja4 == null) {
            return "unexpected response: " + abbreviate(response.body());
        }
        return "ja3 " + ja3 + "    ja4 " + ja4;
    }

    private static String firstMatch(Pattern pattern, String body) {
        var matcher = pattern.matcher(body);
        return matcher.find() ? matcher.group(1) : null;
    }

    private static String abbreviate(String text) {
        var single = text.replace('\n', ' ').replace('\r', ' ');
        return single.length() > 120 ? single.substring(0, 120) + "..." : single;
    }

    private static String familyOf(String profile) {
        if (profile == null) {
            return "";
        }
        var family = new StringBuilder();
        for (var part : profile.split("_")) {
            if (DIGITS.matcher(part).matches()) {
                break;
            }
            if (family.length() > 0) {
                family.append('_');
            }
            family.append(part);
        }
        return family.toString();
    }

    private static List<Integer> versionOf(String profile) {
        var numbers = new ArrayList<Integer>();
        if (profile == null) {
            return numbers;
        }
        for (var part : profile.split("_")) {
            if (DIGITS.matcher(part).matches()) {
                try {
                    numbers.add(Integer.parseInt(part));
                } catch (NumberFormatException ignored) {
                    // A segment too large for an int is not a version we care about.
                }
            }
        }
        return numbers;
    }

    private static int compareVersions(List<Integer> left, List<Integer> right) {
        for (var i = 0; i < Math.min(left.size(), right.size()); i++) {
            var result = Integer.compare(left.get(i), right.get(i));
            if (result != 0) {
                return result;
            }
        }
        return Integer.compare(left.size(), right.size());
    }

    // The spoof server presents its own self-signed CA for awesometls/localhost, so
    // neither the chain nor the 127.0.0.1 hostname would verify.
    private static SSLContext trustAllContext() throws GeneralSecurityException {
        var trustAll = new X509ExtendedTrustManager() {
            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType) {
            }

            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType, Socket socket) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType, Socket socket) {
            }

            @Override
            public void checkClientTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {
            }

            @Override
            public void checkServerTrusted(X509Certificate[] chain, String authType, SSLEngine engine) {
            }

            @Override
            public X509Certificate[] getAcceptedIssuers() {
                return new X509Certificate[0];
            }
        };

        var context = SSLContext.getInstance("TLS");
        context.init(null, new TrustManager[]{trustAll}, null);
        return context;
    }

    private static Color disabledColor() {
        var color = UIManager.getColor("Label.disabledForeground");
        return color == null ? Color.GRAY : color;
    }

    private static JLabel captionLabel(String text) {
        var label = new JLabel(text);
        label.setFont(label.getFont().deriveFont(Font.PLAIN, 11f));
        label.setForeground(disabledColor());
        return label;
    }

    private static JLabel smallLabel() {
        var label = new JLabel(" ");
        label.setFont(label.getFont().deriveFont(Font.PLAIN, 11f));
        return label;
    }

    // Number editors right-align their text field, which looks wrong in a form where
    // every other value starts at the left edge.
    private static void alignLeft(JSpinner spinner) {
        if (spinner.getEditor() instanceof JSpinner.DefaultEditor editor) {
            editor.getTextField().setHorizontalAlignment(JTextField.LEFT);
        }
    }

    private static void addStacked(JPanel panel, JComponent component, int bottomInset) {
        var gc = new GridBagConstraints();
        gc.gridx = 0;
        gc.gridy = GridBagConstraints.RELATIVE;
        gc.weightx = 1;
        gc.weighty = 0;
        gc.fill = GridBagConstraints.HORIZONTAL;
        gc.anchor = GridBagConstraints.WEST;
        gc.insets = new Insets(0, 0, bottomInset, 0);
        panel.add(component, gc);
    }

    /**
     * Small vertical form builder: a single column of full-width rows.
     */
    private static final class Form {
        private final JPanel panel = new JPanel(new GridBagLayout());
        private int row;

        Form() {
            panel.setBorder(new EmptyBorder(12, 12, 12, 12));
        }

        Form section(String title) {
            var label = new JLabel(title);
            label.setFont(label.getFont().deriveFont(Font.BOLD, 12f));
            label.setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(1, 0, 0, 0, Color.LIGHT_GRAY),
                    new EmptyBorder(12, 0, 6, 0)));
            add(label, 0);
            return this;
        }

        Form caption(String text) {
            add(captionLabel(text), 0);
            return this;
        }

        Form field(JComponent component) {
            add(component, 6);
            return this;
        }

        JPanel build() {
            var filler = new JPanel();
            filler.setOpaque(false);
            var gc = new GridBagConstraints();
            gc.gridx = 0;
            gc.gridy = row;
            gc.weightx = 1;
            gc.weighty = 1;
            gc.fill = GridBagConstraints.BOTH;
            panel.add(filler, gc);
            return panel;
        }

        private void add(JComponent component, int bottomInset) {
            var gc = new GridBagConstraints();
            gc.gridx = 0;
            gc.gridy = row++;
            gc.weightx = 1;
            gc.weighty = 0;
            gc.fill = GridBagConstraints.HORIZONTAL;
            gc.anchor = GridBagConstraints.WEST;
            gc.insets = new Insets(0, 0, bottomInset, 0);
            panel.add(component, gc);
        }
    }
}
