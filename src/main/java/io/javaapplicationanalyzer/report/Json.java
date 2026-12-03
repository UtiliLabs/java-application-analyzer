package io.javaapplicationanalyzer.report;

import io.javaapplicationanalyzer.model.RunCancellation;
import java.io.*;
import java.util.*;

/** 제한된 내부 값만 직렬화한다. 소스 본문은 JSON으로 전달하지 않는다. */
public final class Json {
    /** 정적 직렬화 유틸리티. */
    private Json() { }
    public static String text(Object value){
        StringWriter out=new StringWriter();
        try{write(out,value);}catch(IOException impossible){throw new IllegalStateException(impossible);}
        return out.toString();
    }
    /** 내부에서 생성한 문자열, 정수, 불리언, 목록, 맵만 JSON으로 기록한다. */
    public static void write(Writer w, Object value) throws IOException {
        if (value == null) { w.write("null"); return; }
        if (value instanceof Boolean || value instanceof Byte || value instanceof Short || value instanceof Integer || value instanceof Long) { w.write(value.toString()); return; }
        // 실수 타입은 JSON 숫자 규격에 맞는 유한 값만 허용한다.
        if (value instanceof Double || value instanceof Float) { double number=((Number)value).doubleValue(); if(Double.isNaN(number)||Double.isInfinite(number))throw new IllegalArgumentException("non-finite JSON number");w.write(value.toString());return; }
        // 정밀 숫자는 double 변환 없이 원래 정밀도로 기록한다.
        if (value instanceof java.math.BigInteger || value instanceof java.math.BigDecimal) { w.write(value.toString()); return; }
        if (value instanceof String) { string(w,(String)value); return; }
        if (value instanceof Map) {
            RunCancellation.check();
            w.write('{'); boolean first=true;
            for (Map.Entry<?,?> e : ((Map<?,?>)value).entrySet()) { if(!first)w.write(','); first=false; string(w,(String)e.getKey()); w.write(':'); write(w,e.getValue()); }
            w.write('}'); return;
        }
        if (value instanceof Iterable) {
            RunCancellation.check();
            w.write('['); boolean first=true;
            for (Object item : (Iterable<?>)value) { RunCancellation.check();if(!first)w.write(','); first=false; write(w,item); }
            w.write(']'); return;
        }
        throw new IllegalArgumentException("unsupported JSON type");
    }
    /** 제어 문자, 인용부호, 역슬래시 및 surrogate를 안전하게 이스케이프한다. */
    private static void string(Writer w,String s) throws IOException {
        w.write('"');
        for(int i=0;i<s.length();i++) {
            if((i & 1023)==0 && s.length()>1024)RunCancellation.check();
            char c=s.charAt(i);
            if(c=='"' || c=='\\') { w.write('\\'); w.write(c); }
            else if(c==10) { w.write("\\n"); }
            else if(c==13) { w.write("\\r"); }
            else if(c==9) { w.write("\\t"); }
            else if(c<32 || Character.isSurrogate(c)) { w.write(String.format(Locale.ROOT,"\\u%04x",(int)c)); }
            else w.write(c);
        }
        w.write('"');
    }
    /** 키·값 쌍을 선언 순서대로 보존하는 내부 JSON 객체를 만든다. */
    public static Map<String,Object> object(Object... kv) {
        Map<String,Object> m=new LinkedHashMap<>();
        for(int i=0;i<kv.length;i+=2) m.put((String)kv[i],kv[i+1]);
        return m;
    }
}
