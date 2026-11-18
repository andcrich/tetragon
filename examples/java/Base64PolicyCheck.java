// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

/** Run only on an isolated affected JDK/AVX-512 VM, never on a shared lab host. */
public final class Base64PolicyCheck {
    private static volatile int sink;

    public static void main(String[] args) {
        if (args.length != 1 || !"java4shell-bounded-poc".equals(args[0])) {
            throw new IllegalArgumentException("pass java4shell-bounded-poc");
        }
        Base64.Decoder decoder = Base64.getDecoder();
        byte[] valid = "A".repeat(64).getBytes(StandardCharsets.US_ASCII);
        byte[] malformed = ("A".repeat(64) + "=").getBytes(StandardCharsets.US_ASCII);
        byte[] target = new byte[4096];
        for (int i = 0; i < 200_000; i++) {
            sink += decoder.decode(valid, target);
        }
        Arrays.fill(target, (byte) 0x5a);
        String exception = "none";
        try {
            decoder.decode(malformed, target);
        } catch (RuntimeException caught) {
            exception = caught.getClass().getSimpleName();
        }
        int changed = 0;
        int first = -1;
        int last = -1;
        for (int i = 50; i < target.length; i++) {
            if (target[i] != (byte) 0x5a) {
                changed++;
                if (first < 0) first = i;
                last = i;
            }
        }
        System.out.printf("runtime=%s exception=%s changed=%d first=%d last=%d%n",
                System.getProperty("java.runtime.version"),
                exception, changed, first, last);
    }
}
