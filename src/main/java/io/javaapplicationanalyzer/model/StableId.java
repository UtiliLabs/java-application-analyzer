package io.javaapplicationanalyzer.model;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/** 같은 입력으로 동일한 ID를 생성하는 길이 접두사 기반 SHA-256 유틸리티. */
public final class StableId {
    /** 인스턴스가 필요 없는 유틸리티 클래스. */
    private StableId() { }
    /**
     * 유형과 구성 요소로 안정적인 식별자를 만든다. 입력값이 달라지면 ID도 달라진다.
     * @param type 영문 대문자 유형 접두사
     * @param parts 의미가 있는 식별 구성 요소
     * @return 유형 접두사와 SHA-256 16진수 문자열
     */
    public static String of(String type, String... parts) {
        if (!type.matches("[A-Z][A-Z0-9_]*")) throw new IllegalArgumentException("ID type");
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            update(md, "jaa-id-v1"); update(md, type);
            for (String part : parts) update(md, part);
            StringBuilder hex = new StringBuilder(type).append('-');
            for (byte b : md.digest()) hex.append(Character.forDigit((b >>> 4) & 15, 16)).append(Character.forDigit(b & 15, 16));
            return hex.toString();
        } catch (NoSuchAlgorithmException e) { throw new IllegalStateException(e); }
    }
    /** 길이 접두사를 추가하여 ab,c와 a,bc의 입력 경계를 구분한다. */
    private static void update(MessageDigest md, String part) {
        byte[] bytes = part.getBytes(StandardCharsets.UTF_8);
        int n = bytes.length;
        md.update((byte)(n >>> 24)); md.update((byte)(n >>> 16)); md.update((byte)(n >>> 8)); md.update((byte)n); md.update(bytes);
    }
}
