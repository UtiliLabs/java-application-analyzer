package io.javaapplicationanalyzer.config;

import java.util.*;
import java.math.BigDecimal;

/** 외부 코드 실행 및 네트워크 접근 없이 제한된 JSON 문서를 읽는다. */
public final class JsonReader {
    private final String text;private int pos,nodes;
    private final boolean isolatedNumbers;
    private JsonReader(String text,boolean isolatedNumbers){this.text=text;this.isolatedNumbers=isolatedNumbers;}
    /** 깊이·노드·중복 키·잘못된 문자열을 검사한다. 오류에 입력값을 포함하지 않는다. */
    public static Object parse(String text){return parse(text,false);}
    /** 구조적으로 정상인 명세에서 표현할 수 없는 숫자는 개별 제약 미해결로 전달한다. */
    public static Object parseSpecification(String text){return parse(text,true);}
    private static Object parse(String text,boolean isolatedNumbers){
        if(text.length()>10485760)throw bad();
        JsonReader parser=new JsonReader(text,isolatedNumbers);
        Object value=parser.value(0);
        parser.ws();
        if(parser.pos!=text.length())throw bad();
        return value;
    }
    private void ws(){while(pos<text.length()&&" \t\r\n".indexOf(text.charAt(pos))>=0)pos++;}
    private boolean take(char c){ws();if(pos<text.length()&&text.charAt(pos)==c){pos++;return true;}return false;}
    private void expect(char c){if(!take(c))throw bad();}
    private Object value(int depth){if(depth>64||++nodes>250000)throw bad();ws();if(pos>=text.length())throw bad();char c=text.charAt(pos);
        if(c=='{'){pos++;Map<String,Object> m=new LinkedHashMap<>();if(take('}'))return m;do{ws();String key=string();expect(':');if(m.containsKey(key))throw bad();m.put(key,value(depth+1));}while(take(','));expect('}');return m;}
        if(c=='['){pos++;List<Object> list=new ArrayList<>();if(take(']'))return list;do{list.add(value(depth+1));}while(take(','));expect(']');return list;}
        if(c=='"')return string();if(text.startsWith("true",pos)){pos+=4;return true;}if(text.startsWith("false",pos)){pos+=5;return false;}if(text.startsWith("null",pos)){pos+=4;return null;}
        int start=pos;if(c=='-')pos++;if(pos>=text.length())throw bad();if(text.charAt(pos)=='0')pos++;else{if(!digit(text.charAt(pos))||text.charAt(pos)=='0')throw bad();while(pos<text.length()&&digit(text.charAt(pos)))pos++;}if(pos<text.length()&&text.charAt(pos)=='.'){pos++;digits();}if(pos<text.length()&&(text.charAt(pos)=='e'||text.charAt(pos)=='E')){pos++;if(pos<text.length()&&(text.charAt(pos)=='+'||text.charAt(pos)=='-'))pos++;digits();}
        if(pos-start>100){
            if(isolatedNumbers)return null;
            throw bad();
        }
        try{return new BigDecimal(text.substring(start,pos));}
        catch(NumberFormatException ex){
            if(isolatedNumbers)return null;
            throw bad();
        }
    }
    private static boolean digit(char c){return c>='0'&&c<='9';}
    private void digits(){int s=pos;while(pos<text.length()&&digit(text.charAt(pos)))pos++;if(s==pos)throw bad();}
    /** JSON 이스케이프 및 surrogate 쌍을 검증한다. */
    private String string(){if(pos>=text.length()||text.charAt(pos++)!='"')throw bad();StringBuilder b=new StringBuilder();while(pos<text.length()){char c=text.charAt(pos++);if(c=='"'){String s=b.toString();for(int i=0;i<s.length();i++){char q=s.charAt(i);if(Character.isHighSurrogate(q)){if(++i>=s.length()||!Character.isLowSurrogate(s.charAt(i)))throw bad();}else if(Character.isLowSurrogate(q))throw bad();}return s;}if(c<32)throw bad();if(c=='\\'){if(pos>=text.length())throw bad();char e=text.charAt(pos++);switch(e){case '"':case '\\':case '/':c=e;break;case 'b':c='\b';break;case 'f':c='\f';break;case 'n':c='\n';break;case 'r':c='\r';break;case 't':c='\t';break;case 'u':if(pos+4>text.length())throw bad();int v=0;for(int i=0;i<4;i++){int d=hex(text.charAt(pos++));if(d<0)throw bad();v=v*16+d;}c=(char)v;break;default:throw bad();}}b.append(c);if(b.length()>1048576)throw bad();}throw bad();}
    /** JSON 유니코드 escape는 ASCII 16진수 4자리만 허용한다. */
    private static int hex(char c){if(c>='0'&&c<='9')return c-'0';if(c>='a'&&c<='f')return c-'a'+10;if(c>='A'&&c<='F')return c-'A'+10;return -1;}
    private static IllegalArgumentException bad(){return new IllegalArgumentException("JAA_JSON_INVALID");}
}
