package com.swyefun.funloader;

import java.io.ByteArrayInputStream;
import java.security.KeyFactory;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Parses the embedded TrickyStore keybox.xml and converts its PEM keys to JCA objects. */
final class Keybox {
    static final class Scheme {
        final String type; // EC or RSA
        final PrivateKey privateKey;
        final List<X509Certificate> chain;

        Scheme(String type, PrivateKey privateKey, List<X509Certificate> chain) {
            this.type = type;
            this.privateKey = privateKey;
            this.chain = chain;
        }
    }

    private static final Pattern KEY_BLOCK =
            Pattern.compile("<Key[^>]*algorithm\\s*=\\s*\"(ecdsa|rsa)\"[^>]*>(.*?)</Key>", Pattern.DOTALL);
    private static final Pattern PRIVATE_KEY =
            Pattern.compile("<PrivateKey[^>]*>(.*?)</PrivateKey>", Pattern.DOTALL);
    private static final Pattern CERT_BLOCK =
            Pattern.compile("<Certificate[^>]*>(.*?)</Certificate>", Pattern.DOTALL);

    private static final byte[] OID_EC_PUBLIC_KEY = hex("06072a8648ce3d0201");
    private static final byte[] OID_PRIME256V1 = hex("06082a8648ce3d030107");
    private static final byte[] OID_RSA_ENCRYPTION = hex("06092a864886f70d010101");
    private static final byte[] NULL_DER = hex("0500");

    private static Map<String, Scheme> schemes;

    private Keybox() {}

    static synchronized Map<String, Scheme> schemes() {
        if (schemes == null) schemes = parse(KeyboxPayload.XML);
        return schemes;
    }

    private static Map<String, Scheme> parse(String xml) {
        Map<String, Scheme> out = new LinkedHashMap<>();
        Matcher km = KEY_BLOCK.matcher(xml);
        while (km.find()) {
            String alg = km.group(1).toLowerCase();
            String body = km.group(2);
            Matcher pm = PRIVATE_KEY.matcher(body);
            if (!pm.find()) continue;
            List<X509Certificate> certs = new ArrayList<>();
            Matcher cm = CERT_BLOCK.matcher(body);
            while (cm.find()) {
                X509Certificate cert = parseCert(cm.group(1));
                if (cert != null) certs.add(cert);
            }
            if (certs.isEmpty()) continue;
            try {
                if ("ecdsa".equals(alg)) {
                    PrivateKey key = parseEcKey(pm.group(1));
                    out.put("EC", new Scheme("EC", key, certs));
                } else {
                    PrivateKey key = parseRsaKey(pm.group(1));
                    out.put("RSA", new Scheme("RSA", key, certs));
                }
            } catch (Throwable ignored) {
                // keep the other scheme if one keybox entry is malformed
            }
        }
        return out;
    }

    static byte[] decodePem(String pem) {
        String b64 = pem
                .replaceAll("-----BEGIN [^-]+-----", "")
                .replaceAll("-----END [^-]+-----", "")
                .replaceAll("\\s+", "");
        return Base64.getDecoder().decode(b64);
    }

    private static X509Certificate parseCert(String pem) {
        try {
            byte[] der = decodePem(pem);
            CertificateFactory cf = CertificateFactory.getInstance("X.509");
            return (X509Certificate) cf.generateCertificate(new ByteArrayInputStream(der));
        } catch (Throwable t) {
            return null;
        }
    }

    private static PrivateKey parseEcKey(String pem) throws Exception {
        String normalized = pem.replace("\r", "");
        if (normalized.contains("-----BEGIN PRIVATE KEY-----")) {
            byte[] pkcs8 = decodePem(pem);
            return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
        }
        byte[] sec1 = decodePem(pem);
        Der.Node seq = Der.parse(sec1);
        if (!seq.isUniversal(16)) throw new IllegalArgumentException("bad EC key");
        byte[] curveOid = OID_PRIME256V1;
        for (Der.Node child : seq.children()) {
            if (child.isContext(0)) {
                byte[] c = child.content();
                if (c.length > 0) {
                    // [0] usually explicitly wraps the namedCurve OID
                    if (child.constructed) {
                        curveOid = c;
                    } else {
                        curveOid = Der.encode(Der.CLASS_UNIVERSAL, 6, false, c);
                    }
                }
            }
        }
        byte[] algId = Der.sequence(OID_EC_PUBLIC_KEY, curveOid);
        byte[] pkcs8 = Der.sequence(Der.integer(0), algId, Der.encode(Der.CLASS_UNIVERSAL, 4, false, sec1));
        return KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
    }

    private static PrivateKey parseRsaKey(String pem) throws Exception {
        String normalized = pem.replace("\r", "");
        byte[] bytes = decodePem(pem);
        byte[] pkcs8;
        if (normalized.contains("-----BEGIN PRIVATE KEY-----")) {
            pkcs8 = bytes;
        } else {
            byte[] algId = Der.sequence(OID_RSA_ENCRYPTION, NULL_DER);
            pkcs8 = Der.sequence(Der.integer(0), algId, Der.encode(Der.CLASS_UNIVERSAL, 4, false, bytes));
        }
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(pkcs8));
    }

    private static byte[] hex(String s) {
        byte[] out = new byte[s.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(s.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }
}
