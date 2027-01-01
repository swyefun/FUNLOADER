package com.swyefun.funloader;

import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Minimal DER reader/writer used to patch the KeyAttestation X.509 extension. */
final class Der {
    static final int CLASS_UNIVERSAL = 0;
    static final int CLASS_CONTEXT = 2;

    static final class Node {
        final byte[] buf;
        final int start;
        final int contentStart;
        final int contentEnd;
        final int end;
        final int tagClass;
        final int tagNum;
        final boolean constructed;
        List<Node> children;

        Node(byte[] buf, int start, int contentStart, int contentEnd, int end,
             int tagClass, int tagNum, boolean constructed) {
            this.buf = buf;
            this.start = start;
            this.contentStart = contentStart;
            this.contentEnd = contentEnd;
            this.end = end;
            this.tagClass = tagClass;
            this.tagNum = tagNum;
            this.constructed = constructed;
        }

        byte[] raw() {
            return Arrays.copyOfRange(buf, start, end);
        }

        byte[] content() {
            return Arrays.copyOfRange(buf, contentStart, contentEnd);
        }

        List<Node> children() {
            if (children == null) {
                children = new ArrayList<>();
                int p = contentStart;
                while (p < contentEnd) {
                    Node child = parseNode(buf, p, contentEnd);
                    children.add(child);
                    p = child.end;
                }
            }
            return children;
        }

        boolean isContext(int number) {
            return tagClass == CLASS_CONTEXT && tagNum == number;
        }

        boolean isUniversal(int number) {
            return tagClass == CLASS_UNIVERSAL && tagNum == number;
        }
    }

    private Der() {}

    static byte[] readAll(java.io.InputStream in) throws java.io.IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] tmp = new byte[4096];
        int n;
        while ((n = in.read(tmp)) > 0) out.write(tmp, 0, n);
        return out.toByteArray();
    }

    static Node parse(byte[] data) {
        Node n = parseNode(data, 0, data.length);
        if (n.end != data.length) throw new IllegalArgumentException("trailing DER bytes");
        return n;
    }

    static Node parseNode(byte[] buf, int offset, int limit) {
        if (offset >= limit) throw new IllegalArgumentException("DER truncated at tag");
        int p = offset;
        int first = buf[p++] & 0xFF;
        int tagClass = (first >> 6) & 3;
        boolean constructed = (first & 0x20) != 0;
        int tagNum = first & 0x1F;
        if (tagNum == 0x1F) {
            tagNum = 0;
            int v;
            int count = 0;
            do {
                if (p >= limit) throw new IllegalArgumentException("DER truncated in high tag");
                v = buf[p++] & 0xFF;
                tagNum = (tagNum << 7) | (v & 0x7F);
                if (++count > 5) throw new IllegalArgumentException("DER tag too long");
            } while ((v & 0x80) != 0);
        }
        if (p >= limit) throw new IllegalArgumentException("DER truncated at length");
        int lenByte = buf[p++] & 0xFF;
        int length;
        if (lenByte < 0x80) {
            length = lenByte;
        } else if (lenByte == 0x80) {
            throw new IllegalArgumentException("indefinite DER length");
        } else {
            int count = lenByte & 0x7F;
            if (count > 4 || p + count > limit) throw new IllegalArgumentException("bad DER length");
            length = 0;
            for (int i = 0; i < count; i++) {
                length = (length << 8) | (buf[p++] & 0xFF);
            }
            if (length < 0) throw new IllegalArgumentException("negative DER length");
        }
        int contentStart = p;
        int end = contentStart + length;
        if (end < contentStart || end > limit) throw new IllegalArgumentException("DER content overlaps limit");
        return new Node(buf, offset, contentStart, end, end, tagClass, tagNum, constructed);
    }

    static void writeLength(ByteArrayOutputStream out, int length) {
        if (length < 0x80) {
            out.write(length);
        } else if (length <= 0xFF) {
            out.write(0x81);
            out.write(length);
        } else if (length <= 0xFFFF) {
            out.write(0x82);
            out.write(length >>> 8);
            out.write(length);
        } else if (length <= 0xFFFFFF) {
            out.write(0x83);
            out.write(length >>> 16);
            out.write(length >>> 8);
            out.write(length);
        } else {
            out.write(0x84);
            out.write(length >>> 24);
            out.write(length >>> 16);
            out.write(length >>> 8);
            out.write(length);
        }
    }

    static byte[] tag(int tagClass, int tagNum, boolean constructed) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        int first = ((tagClass & 3) << 6) | (constructed ? 0x20 : 0);
        if (tagNum < 31) {
            out.write(first | tagNum);
        } else {
            out.write(first | 0x1F);
            int shift = 28;
            while (shift > 0 && ((tagNum >>> shift) & 0x7F) == 0) shift -= 7;
            while (shift > 0) {
                out.write(0x80 | ((tagNum >>> shift) & 0x7F));
                shift -= 7;
            }
            out.write(tagNum & 0x7F);
        }
        return out.toByteArray();
    }

    static byte[] encode(int tagClass, int tagNum, boolean constructed, byte[] content) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] t = tag(tagClass, tagNum, constructed);
        out.write(t, 0, t.length);
        writeLength(out, content.length);
        out.write(content, 0, content.length);
        return out.toByteArray();
    }

    static byte[] sequence(byte[]... parts) {
        int total = 0;
        for (byte[] p : parts) total += p.length;
        byte[] content = new byte[total];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, content, off, p.length);
            off += p.length;
        }
        return encode(CLASS_UNIVERSAL, 16, true, content);
    }

    static byte[] concat(List<byte[]> parts) {
        int total = 0;
        for (byte[] p : parts) total += p.length;
        byte[] out = new byte[total];
        int off = 0;
        for (byte[] p : parts) {
            System.arraycopy(p, 0, out, off, p.length);
            off += p.length;
        }
        return out;
    }

    static byte[] integer(int value) {
        byte[] buf = new byte[5];
        int n = 0;
        int v = value;
        if (v == 0) {
            return new byte[]{0x02, 0x01, 0x00};
        }
        while (v != 0) {
            buf[4 - n] = (byte) (v & 0xFF);
            v >>>= 8;
            n++;
        }
        int start = 5 - n;
        if ((buf[start] & 0x80) != 0) {
            start--;
            buf[start] = 0;
            n++;
        }
        return encode(CLASS_UNIVERSAL, 2, false, Arrays.copyOfRange(buf, start, start + n));
    }

    static String oidToString(Node oidNode) {
        byte[] c = oidNode.content();
        if (c.length == 0) return "";
        StringBuilder sb = new StringBuilder();
        int first = c[0] & 0xFF;
        sb.append(first / 40).append('.').append(first % 40);
        long value = 0;
        for (int i = 1; i < c.length; i++) {
            int b = c[i] & 0xFF;
            value = (value << 7) | (b & 0x7F);
            if ((b & 0x80) == 0) {
                sb.append('.').append(value);
                value = 0;
            }
        }
        return sb.toString();
    }
}
