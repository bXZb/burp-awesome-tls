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
import java.net.Socket;
import java.net.URI;
import java.net.URL;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.GeneralSecurityException;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.LocalTime;
import java.time.format.DateTimeFormatter;
import java.util.regex.Pattern;

public class SettingsTab {
    private static final DateTimeFormatter CLOCK = DateTimeFormatter.ofPattern("HH:mm:ss");
    private static final Pattern JA3_PATTERN = Pattern.compile("\"ja3_hash\"\\s*:\\s*\"([^\"]+)\"");
    private static final Pattern JA4_PATTERN = Pattern.compile("\"ja4\"\\s*:\\s*\"([^\"]+)\"");
    private static final Color SUCCESS = new Color(0x2E7D32);
    private static final Color WARNING = new Color(0xB26A00);
    private static final Color DANGER = new Color(0xC62828);

    private final Settings settings;
    private final JTabbedPane tabbedPane = new JTabbedPane();

    private JComboBox<String> comboBoxFingerprint;
    private JLabel labelFingerprintWarning;
    private JButton buttonTest;
    private JLabel labelTestResult;
    private JTextArea textAreaHexClientHello;
    private JLabel labelHexCount;
    private JTextField textFieldSpoofProxyAddress;
    private JSpinner spinnerHttpTimeout;
    private JTextField textFieldExternalProxyUrl;
    private JLabel labelSettingsStatus;

    private JCheckBox checkBoxUseInterceptedFingerprint;
    private JTextField textFieldInterceptProxyAddress;
    private JTextField textFieldBurpProxyAddress;
    private JLabel labelProxyState;
    private JLabel labelCaptureState;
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
        buttonTest = new JButton("Test");
        buttonTest.setToolTipText("Send a request through the configured pipeline and report the resulting JA3 and JA4.");
        buttonTest.addActionListener(e -> runTest());

        var fingerprintRow = new JPanel(new BorderLayout(6, 0));
        fingerprintRow.setOpaque(false);
        fingerprintRow.add(comboBoxFingerprint, BorderLayout.CENTER);
        fingerprintRow.add(buttonTest, BorderLayout.EAST);
        form.field(fingerprintRow);

        labelFingerprintWarning = new JLabel(" ");
        labelFingerprintWarning.setFont(labelFingerprintWarning.getFont().deriveFont(Font.PLAIN, 11f));
        form.field(labelFingerprintWarning);

        labelTestResult = new JLabel(" ");
        labelTestResult.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        form.field(labelTestResult);

        form.caption("Custom ClientHello (hex) - overrides the fingerprint above");
        textAreaHexClientHello = new JTextArea(4, 40);
        textAreaHexClientHello.setLineWrap(true);
        textAreaHexClientHello.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        textAreaHexClientHello.setToolTipText("Optional raw ClientHello as a hex stream. When set, it overrides the fingerprint above.");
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
        labelHexCount = new JLabel(" ");
        labelHexCount.setFont(labelHexCount.getFont().deriveFont(Font.PLAIN, 11f));
        hexFooter.add(labelHexCount);
        form.field(hexFooter);

        form.section("Server");
        form.caption("Listen address (restart required)");
        textFieldSpoofProxyAddress = new JTextField();
        textFieldSpoofProxyAddress.setToolTipText("Local address the spoof proxy server listens on. Changing it requires reloading the extension.");
        form.field(textFieldSpoofProxyAddress);

        form.caption("HTTP timeout (seconds)");
        spinnerHttpTimeout = new JSpinner(new SpinnerNumberModel(30, 1, 600, 1));
        spinnerHttpTimeout.setToolTipText("How long a dial waits for the connection to complete.");
        form.field(spinnerHttpTimeout);

        form.section("Outbound");
        form.caption("External proxy URL");
        textFieldExternalProxyUrl = new JTextField();
        textFieldExternalProxyUrl.setToolTipText("Upstream proxy for outbound requests, e.g. socks5://127.0.0.1:1080 or http://127.0.0.1:8080");
        form.field(textFieldExternalProxyUrl);

        form.section(" ");
        var saveRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        saveRow.setOpaque(false);
        var buttonSave = new JButton("Save");
        buttonSave.addActionListener(e -> saveAll());
        saveRow.add(buttonSave);
        labelSettingsStatus = statusLabel();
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
        textFieldBurpProxyAddress.setToolTipText("Address of Burp's own proxy listener, which the relay forwards to.");
        form.field(textFieldBurpProxyAddress);

        form.section("Status");
        labelProxyState = new JLabel(" ");
        labelProxyState.setFont(labelProxyState.getFont().deriveFont(Font.PLAIN, 11f));
        form.field(labelProxyState);
        labelCaptureState = new JLabel(" ");
        labelCaptureState.setFont(labelCaptureState.getFont().deriveFont(Font.PLAIN, 11f));
        form.field(labelCaptureState);

        form.section(" ");
        var saveRow = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 0));
        saveRow.setOpaque(false);
        var buttonSave = new JButton("Save");
        buttonSave.addActionListener(e -> saveAll());
        var buttonRefresh = new JButton("Refresh");
        buttonRefresh.addActionListener(e -> refreshStatus());
        saveRow.add(buttonSave);
        saveRow.add(buttonRefresh);
        labelAdvancedStatus = statusLabel();
        saveRow.add(labelAdvancedStatus);
        form.field(saveRow);

        return form.build();
    }

    private void load() {
        textFieldSpoofProxyAddress.setText(settings.getSpoofProxyAddress());
        textAreaHexClientHello.setText(settings.getHexClientHello());
        textFieldExternalProxyUrl.setText(settings.getExternalProxyUrl());
        spinnerHttpTimeout.setValue(settings.getHttpTimeout());
        textFieldInterceptProxyAddress.setText(settings.getInterceptProxyAddress());
        textFieldBurpProxyAddress.setText(settings.getBurpProxyAddress());
        checkBoxUseInterceptedFingerprint.setSelected(settings.getUseInterceptedFingerprint());

        populateFingerprints();
        selectFingerprint(settings.getFingerprint());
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

    private void updateHexCount() {
        if (labelHexCount == null) {
            return;
        }
        var length = textAreaHexClientHello.getText().trim().length();
        labelHexCount.setText(length == 0 ? "empty" : length + " characters");
    }

    private void saveAll() {
        var fingerprint = (String) comboBoxFingerprint.getSelectedItem();

        settings.setSpoofProxyAddress(textFieldSpoofProxyAddress.getText().trim());
        settings.setFingerprint(fingerprint == null ? "default" : fingerprint);
        settings.setHexClientHello(textAreaHexClientHello.getText().trim());
        settings.setExternalProxyUrl(textFieldExternalProxyUrl.getText().trim());
        settings.setHttpTimeout((int) spinnerHttpTimeout.getValue());
        settings.setInterceptProxyAddress(textFieldInterceptProxyAddress.getText().trim());
        settings.setBurpProxyAddress(textFieldBurpProxyAddress.getText().trim());
        settings.setUseInterceptedFingerprint(checkBoxUseInterceptedFingerprint.isSelected());

        showSaved(labelSettingsStatus);
        showSaved(labelAdvancedStatus);
    }

    private void showSaved(JLabel label) {
        label.setText("Saved " + LocalTime.now().format(CLOCK));
        label.setForeground(SUCCESS);
    }

    private void refreshStatus() {
        if (labelProxyState == null) {
            return;
        }

        boolean running;
        int captured;
        try {
            running = ServerLibrary.INSTANCE.IsInterceptProxyRunning() != 0;
            captured = ServerLibrary.INSTANCE.GetInterceptedClientHelloLength();
        } catch (Throwable t) {
            labelProxyState.setText("Native library unavailable: " + t);
            labelProxyState.setForeground(DANGER);
            labelCaptureState.setText(" ");
            return;
        }

        if (running) {
            labelProxyState.setText("listening on " + settings.getInterceptProxyAddress());
            labelProxyState.setForeground(SUCCESS);
        } else {
            labelProxyState.setText("not listening");
            labelProxyState.setForeground(UIManager.getColor("Label.disabledForeground"));
        }

        if (captured > 0) {
            labelCaptureState.setText("captured ClientHello: " + captured + " hex characters");
        } else {
            labelCaptureState.setText("captured ClientHello: none yet");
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

    private static JLabel statusLabel() {
        var label = new JLabel(" ");
        label.setFont(label.getFont().deriveFont(Font.PLAIN, 11f));
        return label;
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
            var label = new JLabel(text);
            label.setFont(label.getFont().deriveFont(Font.PLAIN, 11f));
            var foreground = UIManager.getColor("Label.disabledForeground");
            label.setForeground(foreground == null ? Color.GRAY : foreground);
            add(label, 0);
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
