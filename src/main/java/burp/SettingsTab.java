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
import java.awt.datatransfer.StringSelection;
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
import java.util.LinkedHashMap;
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
    private static final String PROFILE_DEFAULT = "default";
    private static final int SIDEBAR_WIDTH = 200;

    private final Settings settings;

    /** Family name to its versions, newest first. Built once from the native profile list. */
    private final Map<String, List<String>> versionsByFamily = new LinkedHashMap<>();

    private JComponent root;

    private JLabel labelRelayValue;
    private JLabel labelCapturedValue;
    private JLabel labelEffectiveValue;
    private JButton buttonCopyCaptured;
    private JLabel labelStatus;

    private JComboBox<String> comboBoxProfileFamily;
    private JComboBox<String> comboBoxProfileVersion;
    private JLabel labelFingerprintWarning;
    private JLabel labelFingerprintHint;
    private JButton buttonTest;
    private JLabel labelTestResult;
    private JTextArea textAreaHexClientHello;
    private JLabel labelHexCount;
    private JLabel labelHexFingerprint;

    private JCheckBox checkBoxUseInterceptedFingerprint;
    private JTextField textFieldInterceptProxyAddress;
    private JTextField textFieldBurpProxyAddress;
    private JLabel labelBurpProxyState;
    private JLabel labelCapturedFingerprint;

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

    private int lastCapturedLength;
    private boolean nativeUnavailable;

    public SettingsTab(Settings settings) {
        this.settings = settings;
        this.root = buildRoot();

        load();
        refreshStatus();
    }

    public JComponent getUI() {
        return root;
    }

    private JComponent buildRoot() {
        var panel = new JPanel(new BorderLayout(0, 0));
        panel.setBorder(new EmptyBorder(12, 12, 12, 12));

        var scroll = new JScrollPane(buildContent());
        scroll.setBorder(null);
        scroll.getVerticalScrollBar().setUnitIncrement(16);

        panel.add(buildSidebar(), BorderLayout.WEST);
        panel.add(scroll, BorderLayout.CENTER);
        return panel;
    }

    private JPanel buildSidebar() {
        var sidebar = new JPanel();
        sidebar.setLayout(new BoxLayout(sidebar, BoxLayout.Y_AXIS));
        sidebar.setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(0, 0, 0, 1, Color.LIGHT_GRAY),
                new EmptyBorder(0, 0, 0, 14)));
        sidebar.setPreferredSize(new Dimension(SIDEBAR_WIDTH, 240));

        stack(sidebar, heading("Status"), 6);
        labelRelayValue = sidebarValue(" ");
        stack(sidebar, sidebarRow("Relay", labelRelayValue), 6);
        labelCapturedValue = sidebarValue(" ");
        stack(sidebar, sidebarRow("Captured", labelCapturedValue), 6);
        labelEffectiveValue = sidebarValue(" ");
        stack(sidebar, sidebarRow("Effective", labelEffectiveValue), 10);

        buttonCopyCaptured = new JButton("Copy captured hex");
        buttonCopyCaptured.setToolTipText("Copy the captured ClientHello to the clipboard, ready to paste into the custom ClientHello field.");
        buttonCopyCaptured.addActionListener(e -> copyCapturedHello());
        stack(sidebar, buttonCopyCaptured, 16);

        stack(sidebar, heading("Traffic path"), 6);
        for (var hop : new String[]{"Browser", "-> 8886 relay", "-> 8080 Burp", "-> 8887 spoof", "Target"}) {
            var label = new JLabel(hop);
            label.setFont(label.getFont().deriveFont(Font.PLAIN, 11f));
            label.setForeground(hop.startsWith("->") ? disabledColor() : label.getForeground());
            stack(sidebar, label, 0);
        }

        sidebar.add(Box.createVerticalGlue());

        var buttonSave = new JButton("Save");
        buttonSave.addActionListener(e -> saveAll());
        var buttonRefresh = new JButton("Refresh");
        buttonRefresh.setToolTipText("Re-read the relay state and re-test the addresses.");
        buttonRefresh.addActionListener(e -> refreshStatus());

        stack(sidebar, buttonSave, 6);
        stack(sidebar, buttonRefresh, 8);

        labelStatus = smallLabel();
        stack(sidebar, labelStatus, 0);

        return sidebar;
    }

    private JPanel buildContent() {
        var form = new Form();

        form.section("Fingerprint");
        form.caption("Profile");
        comboBoxProfileFamily = new JComboBox<>();
        comboBoxProfileFamily.setToolTipText("Browser family. default uses the library's generic profile.");
        comboBoxProfileFamily.addActionListener(e -> onFamilyChanged());

        comboBoxProfileVersion = new JComboBox<>();
        comboBoxProfileVersion.setToolTipText("Version to impersonate, newest first.");
        comboBoxProfileVersion.addActionListener(e -> {
            updateFingerprintHint();
            updateEffectiveFingerprint();
        });
        comboBoxProfileVersion.setRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> list, Object value, int index,
                                                          boolean isSelected, boolean cellHasFocus) {
                super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus);
                // index is -1 for the closed combo, 0 for the first entry of the popup.
                if (index == 0 && value != null) {
                    setText(value + " (newest)");
                }
                return this;
            }
        });

        buttonTest = new JButton("Test");
        buttonTest.setToolTipText("Send a request through the pipeline as currently configured in this form, saved or not, and report the JA3 and JA4.");
        buttonTest.addActionListener(e -> runTest());

        var profileRow = new JPanel(new BorderLayout(6, 0));
        profileRow.setOpaque(false);
        var profileSelectors = new JPanel(new BorderLayout(6, 0));
        profileSelectors.setOpaque(false);
        comboBoxProfileFamily.setPreferredSize(new Dimension(112, comboBoxProfileFamily.getPreferredSize().height));
        profileSelectors.add(comboBoxProfileFamily, BorderLayout.WEST);
        profileSelectors.add(comboBoxProfileVersion, BorderLayout.CENTER);
        profileRow.add(profileSelectors, BorderLayout.CENTER);
        profileRow.add(buttonTest, BorderLayout.EAST);
        form.field(profileRow);

        labelFingerprintWarning = smallLabel();
        form.field(labelFingerprintWarning);

        labelFingerprintHint = smallLabel();
        form.field(labelFingerprintHint);

        labelTestResult = new JLabel(" ");
        labelTestResult.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        form.field(labelTestResult);

        form.caption("Custom ClientHello (hex) - overrides the profile");
        textAreaHexClientHello = new JTextArea(4, 40);
        textAreaHexClientHello.setLineWrap(true);
        textAreaHexClientHello.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        textAreaHexClientHello.setToolTipText("Optional raw ClientHello as a hex stream. Overrides the profile above, but not a captured one.");
        textAreaHexClientHello.getDocument().addDocumentListener(new DocumentListener() {
            @Override
            public void insertUpdate(DocumentEvent e) {
                onHexChanged();
            }

            @Override
            public void removeUpdate(DocumentEvent e) {
                onHexChanged();
            }

            @Override
            public void changedUpdate(DocumentEvent e) {
                onHexChanged();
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

        labelHexFingerprint = new JLabel(" ");
        labelHexFingerprint.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        form.field(labelHexFingerprint);

        form.section("Intercept a real browser");
        checkBoxUseInterceptedFingerprint = new JCheckBox("Use intercepted TLS fingerprint");
        checkBoxUseInterceptedFingerprint.setToolTipText("Capture the ClientHello of whatever browser connects to the relay and replay it outbound. Wins over everything else.");
        checkBoxUseInterceptedFingerprint.addActionListener(e -> updateEffectiveFingerprint());
        form.field(checkBoxUseInterceptedFingerprint);

        form.caption("Relay address (restart required)");
        textFieldInterceptProxyAddress = new JTextField();
        textFieldInterceptProxyAddress.setToolTipText("Local address the relay listens on. Point your browser's proxy here so its ClientHello can be captured.");
        form.field(textFieldInterceptProxyAddress);

        form.caption("Burp proxy address");
        textFieldBurpProxyAddress = new JTextField();
        textFieldBurpProxyAddress.setToolTipText("Address of Burp's own proxy listener, which the relay forwards to. The Extensions API cannot list listeners, so this is filled in by hand.");
        form.field(textFieldBurpProxyAddress);

        labelBurpProxyState = smallLabel();
        form.field(labelBurpProxyState);

        labelCapturedFingerprint = new JLabel(" ");
        labelCapturedFingerprint.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 11));
        form.field(labelCapturedFingerprint);

        form.section("Server and outbound");
        form.caption("Listen address (restart required)");
        textFieldSpoofProxyAddress = new JTextField();
        textFieldSpoofProxyAddress.setToolTipText("Local address the spoof proxy server listens on. Changing it requires reloading the extension.");
        form.field(textFieldSpoofProxyAddress);

        form.caption("HTTP timeout (seconds)");
        spinnerHttpTimeout = new JSpinner(new SpinnerNumberModel(30, 1, 600, 1));
        spinnerHttpTimeout.setToolTipText("How long a dial waits for the connection to complete.");
        alignLeft(spinnerHttpTimeout);
        disableGrouping(spinnerHttpTimeout);
        form.field(spinnerHttpTimeout);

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
        disableGrouping(spinnerProxyPort);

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

        return form.build();
    }

    private void load() {
        textFieldSpoofProxyAddress.setText(settings.getSpoofProxyAddress());
        textAreaHexClientHello.setText(settings.getHexClientHello());
        spinnerHttpTimeout.setValue(settings.getHttpTimeout());
        textFieldInterceptProxyAddress.setText(settings.getInterceptProxyAddress());
        textFieldBurpProxyAddress.setText(settings.getBurpProxyAddress());
        checkBoxUseInterceptedFingerprint.setSelected(settings.getUseInterceptedFingerprint());

        populateProfiles();
        selectProfile(settings.getFingerprint());
        updateFingerprintHint();
        loadProxyUrl(settings.getExternalProxyUrl());
        updateProxyFields();
        onHexChanged();
        updateEffectiveFingerprint();
    }

    private void populateProfiles() {
        String[] profiles;
        try {
            profiles = settings.getFingerprints();
        } catch (Throwable t) {
            // The native library is missing or failed to load. Keep the page usable and say
            // why, instead of letting the whole extension fail to load with a stack trace.
            profiles = new String[]{PROFILE_DEFAULT};
            nativeUnavailable = true;
            labelFingerprintWarning.setText("Native library unavailable: " + t);
            labelFingerprintWarning.setForeground(DANGER);
        }

        versionsByFamily.clear();
        var hasDefault = false;
        for (var profile : profiles) {
            var family = familyOf(profile);
            var suffix = suffixOf(profile);
            if (family.isEmpty()) {
                continue;
            }
            if (suffix.isEmpty()) {
                hasDefault = hasDefault || PROFILE_DEFAULT.equals(family);
                continue;
            }
            versionsByFamily.computeIfAbsent(family, key -> new ArrayList<>()).add(suffix);
        }

        for (var versions : versionsByFamily.values()) {
            versions.sort((left, right) -> compareVersions(versionOf(right), versionOf(left)));
        }

        var families = new ArrayList<String>();
        if (hasDefault) {
            families.add(PROFILE_DEFAULT);
        }
        families.addAll(versionsByFamily.keySet());

        comboBoxProfileFamily.setModel(new DefaultComboBoxModel<>(families.toArray(new String[0])));
    }

    private void onFamilyChanged() {
        var family = (String) comboBoxProfileFamily.getSelectedItem();
        var versions = versionsByFamily.get(family);

        if (versions == null) {
            comboBoxProfileVersion.setModel(new DefaultComboBoxModel<>(new String[0]));
            comboBoxProfileVersion.setEnabled(false);
        } else {
            comboBoxProfileVersion.setModel(new DefaultComboBoxModel<>(versions.toArray(new String[0])));
            comboBoxProfileVersion.setSelectedIndex(0);
            comboBoxProfileVersion.setEnabled(true);
        }

        updateFingerprintHint();
        updateEffectiveFingerprint();
    }

    private void selectProfile(String saved) {
        var family = familyOf(saved);
        var suffix = suffixOf(saved);

        if (suffix.isEmpty() || !versionsByFamily.containsKey(family)) {
            comboBoxProfileFamily.setSelectedItem(PROFILE_DEFAULT);
            if (!PROFILE_DEFAULT.equals(saved) && !nativeUnavailable) {
                // Profiles get renamed between releases. Keeping the stale name means every
                // request fails later with an opaque error from the native side.
                labelFingerprintWarning.setText("Saved profile \"" + saved + "\" is no longer available, using default.");
                labelFingerprintWarning.setForeground(WARNING);
            }
            return;
        }

        comboBoxProfileFamily.setSelectedItem(family);
        comboBoxProfileVersion.setSelectedItem(suffix);
    }

    private String selectedProfile() {
        var family = (String) comboBoxProfileFamily.getSelectedItem();
        if (family == null || PROFILE_DEFAULT.equals(family)) {
            return PROFILE_DEFAULT;
        }
        var version = (String) comboBoxProfileVersion.getSelectedItem();
        return version == null ? family : family + "_" + version;
    }

    private void updateFingerprintHint() {
        if (labelFingerprintHint == null) {
            return;
        }

        var versions = versionsByFamily.get(familyOf(selectedProfile()));
        if (versions == null || versions.isEmpty()) {
            labelFingerprintHint.setText(" ");
            return;
        }

        var selected = suffixOf(selectedProfile());
        if (versions.get(0).equals(selected)) {
            labelFingerprintHint.setText("newest of its family");
            labelFingerprintHint.setForeground(SUCCESS);
        } else {
            labelFingerprintHint.setText("older than " + familyOf(selectedProfile()) + "_" + versions.get(0));
            labelFingerprintHint.setForeground(WARNING);
        }
    }

    private void onHexChanged() {
        if (labelHexCount == null || labelHexFingerprint == null) {
            return;
        }
        var text = textAreaHexClientHello.getText().trim();
        labelHexCount.setText(text.isEmpty() ? "empty" : text.length() + " characters");
        labelHexFingerprint.setText(describeFingerprint(text, false));
        updateEffectiveFingerprint();
    }

    /**
     * Mirrors the precedence the Go side applies: a captured ClientHello beats a pasted
     * one, which beats the profile. Computed from saved settings, since that is what the
     * next request will actually use.
     */
    private void updateEffectiveFingerprint() {
        if (labelEffectiveValue == null) {
            return;
        }

        var profile = settings.getFingerprint();
        var hex = settings.getHexClientHello();
        var intercepted = settings.getUseInterceptedFingerprint();

        String source;
        if (intercepted && lastCapturedLength > 0) {
            source = "intercepted";
        } else if (intercepted && !hex.isEmpty()) {
            source = "custom hex";
        } else if (!hex.isEmpty()) {
            source = "custom hex";
        } else {
            source = "profile";
        }

        labelEffectiveValue.setText(source);

        var unsaved = !profile.equals(selectedProfile())
                || !hex.equals(textAreaHexClientHello.getText().trim())
                || intercepted != checkBoxUseInterceptedFingerprint.isSelected();
        if (unsaved) {
            labelEffectiveValue.setForeground(WARNING);
            labelEffectiveValue.setToolTipText("The form has unsaved changes; the next request still uses the saved settings.");
        } else {
            labelEffectiveValue.setForeground(UIManager.getColor("Label.foreground"));
            labelEffectiveValue.setToolTipText(null);
        }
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
        settings.setSpoofProxyAddress(textFieldSpoofProxyAddress.getText().trim());
        settings.setFingerprint(selectedProfile());
        settings.setHexClientHello(textAreaHexClientHello.getText().trim());
        settings.setExternalProxyUrl(composeProxyUrl());
        settings.setHttpTimeout((int) spinnerHttpTimeout.getValue());
        settings.setInterceptProxyAddress(textFieldInterceptProxyAddress.getText().trim());
        settings.setBurpProxyAddress(textFieldBurpProxyAddress.getText().trim());
        settings.setUseInterceptedFingerprint(checkBoxUseInterceptedFingerprint.isSelected());

        labelStatus.setText("Saved " + LocalTime.now().format(CLOCK));
        labelStatus.setForeground(SUCCESS);

        refreshStatus();
    }

    private void refreshStatus() {
        if (labelRelayValue == null) {
            return;
        }

        checkReachable(settings.getBurpProxyAddress(), labelBurpProxyState);

        if (selectedProxyScheme().isEmpty()) {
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
            labelRelayValue.setText("native library unavailable");
            labelRelayValue.setForeground(DANGER);
            labelCapturedValue.setText(" ");
            labelEffectiveValue.setText(" ");
            labelCapturedFingerprint.setText(" ");
            return;
        }

        lastCapturedLength = captured;

        if (running) {
            labelRelayValue.setText("listening on " + settings.getInterceptProxyAddress());
            labelRelayValue.setForeground(SUCCESS);
        } else {
            labelRelayValue.setText("not listening");
            labelRelayValue.setForeground(disabledColor());
        }

        if (captured > 0) {
            labelCapturedValue.setText(captured + " hex");
            labelCapturedValue.setForeground(UIManager.getColor("Label.foreground"));
            labelCapturedFingerprint.setText(describeFingerprint(capturedHello, true));
        } else {
            labelCapturedValue.setText("none yet");
            labelCapturedValue.setForeground(disabledColor());
            labelCapturedFingerprint.setText(" ");
        }

        updateEffectiveFingerprint();
    }

    private void copyCapturedHello() {
        try {
            var hex = ServerLibrary.INSTANCE.GetInterceptedClientHello();
            if (hex == null || hex.isEmpty()) {
                labelStatus.setText("nothing captured yet");
                labelStatus.setForeground(WARNING);
                return;
            }

            Toolkit.getDefaultToolkit().getSystemClipboard()
                    .setContents(new StringSelection(hex), null);
            labelStatus.setText("copied " + hex.length() + " hex");
            labelStatus.setForeground(SUCCESS);
        } catch (Throwable t) {
            labelStatus.setText("copy failed");
            labelStatus.setForeground(DANGER);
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
        var config = currentTransportConfig(target, new String[0]);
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

    /**
     * Builds the configuration from what the form currently shows rather than from saved
     * settings, so Test exercises the profile you just picked instead of the last saved one.
     */
    private TransportConfig currentTransportConfig(URL requestURL, String[] headerOrder) {
        var config = new TransportConfig();
        config.Fingerprint = selectedProfile();
        config.HexClientHello = textAreaHexClientHello.getText().trim();
        config.HttpTimeout = (int) spinnerHttpTimeout.getValue();
        config.UseInterceptedFingerprint = checkBoxUseInterceptedFingerprint.isSelected();
        config.BurpAddr = textFieldBurpProxyAddress.getText().trim();
        config.InterceptProxyAddr = textFieldInterceptProxyAddress.getText().trim();
        config.ExternalProxyUrl = composeProxyUrl();
        config.Host = requestURL.getPort() == -1
                ? requestURL.getHost()
                : requestURL.getHost() + ":" + requestURL.getPort();
        config.Scheme = requestURL.getProtocol();
        config.HeaderOrder = headerOrder;
        return config;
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

    /** The part of a profile name after the family, e.g. "152" or "16_0". */
    private static String suffixOf(String profile) {
        var family = familyOf(profile);
        if (family.isEmpty() || profile == null || profile.length() <= family.length()) {
            return "";
        }
        return profile.substring(family.length() + 1);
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

    private static JLabel heading(String text) {
        var label = new JLabel(text);
        label.setFont(label.getFont().deriveFont(Font.BOLD, 12f));
        return label;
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

    private static JLabel sidebarValue(String text) {
        var label = new JLabel(text);
        label.setFont(label.getFont().deriveFont(Font.PLAIN, 12f));
        return label;
    }

    private static JPanel sidebarRow(String caption, JLabel value) {
        var panel = new JPanel(new BorderLayout(0, 1));
        panel.setOpaque(false);
        panel.add(captionLabel(caption), BorderLayout.NORTH);
        panel.add(value, BorderLayout.CENTER);
        return panel;
    }

    private static void stack(JPanel panel, JComponent component, int gap) {
        component.setAlignmentX(Component.LEFT_ALIGNMENT);
        var preferred = component.getPreferredSize();
        component.setMaximumSize(new Dimension(Integer.MAX_VALUE, preferred.height));
        panel.add(component);
        if (gap > 0) {
            panel.add(Box.createVerticalStrut(gap));
        }
    }

    // Number editors right-align their text field, which looks wrong in a form where
    // every other value starts at the left edge.
    private static void alignLeft(JSpinner spinner) {
        if (spinner.getEditor() instanceof JSpinner.DefaultEditor editor) {
            editor.getTextField().setHorizontalAlignment(JTextField.LEFT);
        }
    }

    // A port of 10808 renders as "10,808" otherwise, which the spinner then refuses to
    // parse back, so the value silently reverts.
    private static void disableGrouping(JSpinner spinner) {
        if (spinner.getEditor() instanceof JSpinner.NumberEditor editor) {
            editor.getFormat().setGroupingUsed(false);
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
            panel.setBorder(new EmptyBorder(0, 14, 0, 0));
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
