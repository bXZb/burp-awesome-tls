package burp;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Parses a raw TLS ClientHello record and derives JA3 and JA4 from it.
 *
 * Everything here works offline: it only needs the bytes a client sent, so the
 * fingerprint of a captured handshake can be read without asking a remote service.
 */
final class ClientHelloFingerprint {
    private static final int HANDSHAKE_RECORD = 0x16;
    private static final int CLIENT_HELLO = 0x01;

    private static final int EXT_SERVER_NAME = 0x0000;
    private static final int EXT_SUPPORTED_GROUPS = 0x000a;
    private static final int EXT_POINT_FORMATS = 0x000b;
    private static final int EXT_SIGNATURE_ALGORITHMS = 0x000d;
    private static final int EXT_ALPN = 0x0010;
    private static final int EXT_SUPPORTED_VERSIONS = 0x002b;

    private final int legacyVersion;
    private final List<Integer> cipherSuites = new ArrayList<>();
    private final List<Integer> extensions = new ArrayList<>();
    private final List<Integer> supportedGroups = new ArrayList<>();
    private final List<Integer> pointFormats = new ArrayList<>();
    private final List<Integer> signatureAlgorithms = new ArrayList<>();
    private String alpn;
    private boolean hasServerName;
    private int supportedVersion = -1;

    private ClientHelloFingerprint(int legacyVersion) {
        this.legacyVersion = legacyVersion;
    }

    static ClientHelloFingerprint parse(byte[] raw) {
        if (raw == null || raw.length < 44) {
            throw new IllegalArgumentException("ClientHello too short");
        }
        if (u8(raw, 0) != HANDSHAKE_RECORD || u8(raw, 5) != CLIENT_HELLO) {
            throw new IllegalArgumentException("not a ClientHello record");
        }

        var hello = new ClientHelloFingerprint(u16(raw, 9));
        var position = 11 + 32;                          // legacy version, random
        position += 1 + u8(raw, position);               // session id

        var cipherLength = u16(raw, position);
        position += 2;
        for (var offset = 0; offset + 1 < cipherLength; offset += 2) {
            // GREASE ciphers are randomised per connection, so JA3 and JA4 both drop them.
            // Leaving one in changes the count and the cipher hash.
            var cipher = u16(raw, position + offset);
            if (!isGrease(cipher)) {
                hello.cipherSuites.add(cipher);
            }
        }
        position += cipherLength;

        position += 1 + u8(raw, position);               // compression methods

        if (position + 2 <= raw.length) {
            var end = Math.min(raw.length, position + 2 + u16(raw, position));
            hello.readExtensions(raw, position + 2, end);
        }
        return hello;
    }

    private void readExtensions(byte[] raw, int position, int end) {
        while (position + 4 <= end) {
            var type = u16(raw, position);
            var length = u16(raw, position + 2);
            var data = position + 4;
            if (data + length > end) {
                return;
            }

            // GREASE values are deliberately ignored by both JA3 and JA4: they are
            // randomised per connection and would make every fingerprint unique.
            if (!isGrease(type)) {
                extensions.add(type);
                switch (type) {
                    case EXT_SERVER_NAME -> hasServerName = length > 0;
                    case EXT_SUPPORTED_GROUPS -> readU16List(raw, data, length, supportedGroups);
                    case EXT_POINT_FORMATS -> readU8List(raw, data, length, pointFormats);
                    case EXT_SIGNATURE_ALGORITHMS -> readU16List(raw, data, length, signatureAlgorithms);
                    case EXT_ALPN -> readAlpn(raw, data, length);
                    case EXT_SUPPORTED_VERSIONS -> supportedVersion = highestVersion(raw, data, length);
                    default -> {
                    }
                }
            }
            position = data + length;
        }
    }

    private static void readU16List(byte[] raw, int data, int length, List<Integer> target) {
        if (length < 2) {
            return;
        }
        var listLength = Math.min(u16(raw, data), length - 2);
        for (var offset = 0; offset + 1 < listLength; offset += 2) {
            var value = u16(raw, data + 2 + offset);
            if (!isGrease(value)) {
                target.add(value);
            }
        }
    }

    private static void readU8List(byte[] raw, int data, int length, List<Integer> target) {
        if (length < 1) {
            return;
        }
        var listLength = Math.min(u8(raw, data), length - 1);
        for (var offset = 0; offset < listLength; offset++) {
            target.add(u8(raw, data + 1 + offset));
        }
    }

    private void readAlpn(byte[] raw, int data, int length) {
        if (length < 3) {
            return;
        }
        var nameLength = u8(raw, data + 2);
        if (nameLength == 0 || 3 + nameLength > length) {
            return;
        }
        alpn = new String(raw, data + 3, nameLength, java.nio.charset.StandardCharsets.US_ASCII);
    }

    private static int highestVersion(byte[] raw, int data, int length) {
        if (length < 1) {
            return -1;
        }
        var listLength = Math.min(u8(raw, data), length - 1);
        var highest = -1;
        for (var offset = 0; offset + 1 < listLength; offset += 2) {
            var version = u16(raw, data + 1 + offset);
            if (!isGrease(version) && version > highest) {
                highest = version;
            }
        }
        return highest;
    }

    String ja3() {
        return md5(String.join(",",
                String.valueOf(legacyVersion),
                joinDecimal(cipherSuites),
                joinDecimal(extensions),
                joinDecimal(supportedGroups),
                joinDecimal(pointFormats)));
    }

    String ja4() {
        var prefix = "t"
                + versionCode()
                + (hasServerName ? "d" : "i")
                + String.format(Locale.ROOT, "%02d", Math.min(cipherSuites.size(), 99))
                // The count covers every non-GREASE extension, SNI and ALPN included;
                // only the hash below leaves those two out.
                + String.format(Locale.ROOT, "%02d", Math.min(extensions.size(), 99))
                + alpnCode();

        var ciphers = sha256(joinHex(sorted(cipherSuites)));
        var extensionPart = joinHex(hashableExtensions());
        if (!signatureAlgorithms.isEmpty()) {
            extensionPart += "_" + joinHex(signatureAlgorithms);
        }

        return prefix + "_" + ciphers.substring(0, 12) + "_" + sha256(extensionPart).substring(0, 12);
    }

    private String versionCode() {
        return switch (supportedVersion) {
            case 0x0304 -> "13";
            case 0x0303 -> "12";
            case 0x0302 -> "11";
            case 0x0301 -> "10";
            default -> "00";
        };
    }

    private String alpnCode() {
        if (alpn == null || alpn.isEmpty()) {
            return "00";
        }
        return "" + alpn.charAt(0) + alpn.charAt(alpn.length() - 1);
    }

    // JA4 hashes every extension except SNI and ALPN, which vary per destination.
    private List<Integer> hashableExtensions() {
        var result = new ArrayList<Integer>();
        for (var extension : extensions) {
            if (extension != EXT_SERVER_NAME && extension != EXT_ALPN) {
                result.add(extension);
            }
        }
        return sorted(result);
    }

    private static List<Integer> sorted(List<Integer> values) {
        var copy = new ArrayList<>(values);
        Collections.sort(copy);
        return copy;
    }

    private static String joinDecimal(List<Integer> values) {
        var builder = new StringBuilder();
        for (var value : values) {
            if (builder.length() > 0) {
                builder.append('-');
            }
            builder.append(value);
        }
        return builder.toString();
    }

    private static String joinHex(List<Integer> values) {
        var builder = new StringBuilder();
        for (var value : values) {
            if (builder.length() > 0) {
                builder.append(',');
            }
            builder.append(String.format(Locale.ROOT, "%04x", value));
        }
        return builder.toString();
    }

    private static boolean isGrease(int value) {
        return (value & 0x0f0f) == 0x0a0a && (value >> 8) == (value & 0xff);
    }

    private static int u8(byte[] raw, int position) {
        return raw[position] & 0xff;
    }

    private static int u16(byte[] raw, int position) {
        return (u8(raw, position) << 8) | u8(raw, position + 1);
    }

    private static String md5(String value) {
        return hex(digest("MD5", value));
    }

    private static String sha256(String value) {
        return hex(digest("SHA-256", value));
    }

    private static byte[] digest(String algorithm, String value) {
        try {
            return MessageDigest.getInstance(algorithm).digest(value.getBytes(java.nio.charset.StandardCharsets.US_ASCII));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(algorithm + " unavailable", e);
        }
    }

    private static String hex(byte[] bytes) {
        var builder = new StringBuilder(bytes.length * 2);
        for (var b : bytes) {
            builder.append(String.format(Locale.ROOT, "%02x", b));
        }
        return builder.toString();
    }
}
