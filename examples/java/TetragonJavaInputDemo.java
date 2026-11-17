// SPDX-License-Identifier: Apache-2.0
// Copyright Authors of Tetragon

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

// Run with the unique argument "tetragon-java-input-demo" so the example
// policy targets only this JVM. The two calls use the same malformed bytes.
public final class TetragonJavaInputDemo {
    public static void main(String[] args) {
        if (args.length != 1 || !"tetragon-java-input-demo".equals(args[0])) {
            throw new IllegalArgumentException("pass tetragon-java-input-demo");
        }
        byte[] input = new byte[129];
        Arrays.fill(input, (byte) 'A');
        input[128] = '=';
        System.out.println("input.length=" + input.length
                + " input[last]=" + new String(input, 128, 1, StandardCharsets.US_ASCII));

        Base64.Decoder decoder = Base64.getDecoder();
        try {
            decoder.decode(input);
            System.out.println("unselected=returned");
        } catch (RuntimeException e) {
            System.out.println("unselected=" + e.getClass().getSimpleName());
        }
        try {
            decoder.decode(input, new byte[128]);
            System.out.println("selected=returned");
        } catch (RuntimeException e) {
            System.out.println("selected=" + e.getClass().getSimpleName());
        }
    }
}
