package io.javaapplicationanalyzer.analysis;

import java.util.ArrayList;
import java.util.List;

/**
 * 제한된 문자 클래스와 반복 길이로 구성된 검증 패턴의 합성기.
 * 외부 정규식을 실행하지 않으며 리터럴 값이나 원본 패턴을 결과에 복사하지 않는다.
 */
final class BoundedPatternSample {
    private static final int LIMIT = 256;
    private static final String[] CLASSES = {"[A-Z]", "[a-z]", "[0-9]", "[A-Za-z]", "[a-zA-Z]", "[A-Za-z0-9]", "[a-zA-Z0-9]", "[0-9A-Za-z]", "[A-Z0-9]", "[a-z0-9]", "\\d", "\\w"};
    private static final char[] VALUES = {'A','a','0','A','a','A','a','0','A','a','0','a'};
    private BoundedPatternSample() {}

    private static final class Segment {
        final char value;
        final int min, max;
        final String chars;
        Segment(int index, int min, int max) { this.value=VALUES[index];this.chars=CLASSES[index];this.min=min;this.max=max; }
        boolean accepts(char c){
            return (chars.contains("A-Z")||chars.equals("\\w"))&&c>='A'&&c<='Z'
                    ||(chars.contains("a-z")||chars.equals("\\w"))&&c>='a'&&c<='z'
                    ||(chars.contains("0-9")||chars.equals("\\w")||chars.equals("\\d"))&&c>='0'&&c<='9'
                    ||chars.equals("\\w")&&c=='_';
        }
    }

    /** 지원 문법의 교집합에서만 값을 생성한다. 그룹·선택·역참조·리터럴은 거부한다. */
    static String generate(String pattern, int minLength, int maxLength) {
        if(minLength<0||maxLength>LIMIT||minLength>maxLength)return null;
        List<Segment> segments=parse(pattern);
        if(segments==null)return null;
        int minimum=0,maximum=0;for(Segment s:segments){minimum+=s.min;maximum+=s.max;}
        int size=Math.max(minimum,minLength);if(size>Math.min(maximum,maxLength))return null;
        int extra=size-minimum;StringBuilder out=new StringBuilder(size);
        for(Segment s:segments){int n=Math.min(extra,s.max-s.min);extra-=n;for(int i=0;i<s.min+n;i++)out.append(s.value);}
        return out.toString();
    }
    static boolean supported(String pattern){return parse(pattern)!=null;}
    /** 입력이 패턴을 온전히 충족하는지 반복 상한 내에서 대조한다. */
    static boolean matches(String pattern,String value){
        List<Segment> segments=parse(pattern);
        if(segments==null||value.length()>LIMIT)return false;
        boolean[] previous=new boolean[value.length()+1];previous[0]=true;
        for(Segment segment:segments){
            boolean[] next=new boolean[previous.length];
            for(int i=0;i<previous.length;i++)if(previous[i]){
                if(segment.min==0)next[i]=true;
                for(int j=1;j<=segment.max&&i+j<previous.length&&segment.accepts(value.charAt(i+j-1));j++)
                    if(j>=segment.min)next[i+j]=true;
            }
            previous=next;
        }
        return previous[value.length()];
    }
    private static List<Segment> parse(String pattern){
        if(pattern==null||pattern.length()>512)return null;
        int start=pattern.startsWith("^")?1:0, end=pattern.endsWith("$")?pattern.length()-1:pattern.length();
        List<Segment> segments=new ArrayList<>();
        for(int i=start;i<end;){
            int index=-1;
            for(int k=0;k<CLASSES.length;k++)if(pattern.startsWith(CLASSES[k],i)){index=k;break;}
            if(index<0)return null;
            i+=CLASSES[index].length();int min=1,max=1;
            if(i<end){
                char q=pattern.charAt(i);
                if(q=='?'||q=='*'||q=='+'){min=q=='+'?1:0;max=q=='?'?1:LIMIT;i++;}
                else if(q=='{'){
                    int close=pattern.indexOf('}',i+1);if(close<0||close>=end)return null;
                    String count=pattern.substring(i+1,close);
                    String[] values=count.split(",",-1);
                    if(values.length>2||!values[0].matches("[0-9]{1,3}")||values.length==2&&!values[1].matches("[0-9]{0,3}"))return null;
                    min=Integer.parseInt(values[0]);max=values.length==1?min:values[1].isEmpty()?LIMIT:Integer.parseInt(values[1]);
                    if(min>max||min>LIMIT)return null;max=Math.min(max,LIMIT);i=close+1;
                }
            }
            segments.add(new Segment(index,min,max));
        }
        if(segments.isEmpty())return null;
        return segments;
    }
}
