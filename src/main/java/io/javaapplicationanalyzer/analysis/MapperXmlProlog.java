package io.javaapplicationanalyzer.analysis;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** MyBatis 공식 외부 DTD 선언만 메모리에서 공백으로 치환한다. DTD를 읽거나 해석하지 않는다. */
final class MapperXmlProlog {
    // XML 공백만 허용하며 내부 서브셋·사용자 엔티티·임의 URL은 허용하지 않는다.
    private static final String WS = "[ \\t\\r\\n]";
    private static final Pattern MAPPER_DTD = dtd("mapper","Mapper");
    private static final Pattern CONFIG_DTD = dtd("configuration","Config");

    private static Pattern dtd(String root,String title){
        String suffix=title.toLowerCase(java.util.Locale.ROOT);
        return Pattern.compile("<!DOCTYPE"+WS+"+"+root+WS+"+PUBLIC"+WS+"+(['\"])-//mybatis\\.org//DTD "+title+" 3\\.0//EN\\1"
                +WS+"+(['\"])https?://mybatis\\.org/dtd/mybatis-3-"+suffix+"\\.dtd\\2"+WS+"*>");
    }

    /** 유틸리티 인스턴스를 생성하지 않는다. */
    private MapperXmlProlog() { }

    /** 공식 선언의 문자만 공백으로 바꾸어 원본 줄·열 위치를 유지한다. 그 외 선언은 안전 파서에서 거부한다. */
    static String strip(String source) {
        int start = source.startsWith("\uFEFF") ? 1 : source.startsWith("\u00EF\u00BB\u00BF") ? 3 : 0;
        if (source.startsWith("<?xml", start) && start + 5 < source.length() && whitespace(source.charAt(start + 5))) {
            int end = source.indexOf("?>", start + 5);
            if (end < 0) return source;
            start = end + 2;
        }
        // 반복 정규식 대신 선형 탐색으로 긴 공백과 주석에 대한 스택 고갈을 방지한다.
        while (start < source.length()) {
            if (whitespace(source.charAt(start))) { start++; continue; }
            if (source.startsWith("<!--", start)) {
                int end = source.indexOf("-->", start + 4);
                if (end < 0) return source;
                start = end + 3;
                continue;
            }
            break;
        }
        Matcher dtd = MAPPER_DTD.matcher(source);
        dtd.region(start, source.length());
        if(!dtd.lookingAt()){
            dtd=CONFIG_DTD.matcher(source);
            dtd.region(start,source.length());
            if(!dtd.lookingAt())return source;
        }
        StringBuilder safe = new StringBuilder(source);
        // 줄바꿈을 보존해야 진단의 실제 소스 위치가 달라지지 않는다.
        for (int i = dtd.start(); i < dtd.end(); i++) {
            char c = safe.charAt(i);
            if (c != '\r' && c != '\n') safe.setCharAt(i, ' ');
        }
        return safe.toString();
    }

    /** XML 표준의 공백 문자만 인식한다. */
    private static boolean whitespace(char c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n'; }
}
