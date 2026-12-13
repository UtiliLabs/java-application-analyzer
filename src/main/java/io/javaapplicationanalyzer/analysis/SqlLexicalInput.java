package io.javaapplicationanalyzer.analysis;

import java.util.*;
import java.util.regex.*;

/** SQL 구조 분석에 필요한 토큰만 보관한다. 값 리터럴은 원본 대신 종류 표지를 사용한다. */
final class SqlLexicalInput {
    static final String STRING="'[REDACTED]'", NUMBER="[NUMBER]";
    private static final Pattern IDENT=Pattern.compile("[A-Za-z_][A-Za-z0-9_]*");
    private static final Pattern BIND=Pattern.compile("#\\{[A-Za-z_][A-Za-z0-9_]*(?:\\.[A-Za-z_][A-Za-z0-9_]*){0,6}\\}");
    private static final Pattern JPA_NAMED=Pattern.compile(":([A-Za-z_][A-Za-z0-9_]*)");
    private static final Pattern JPA_POSITION=Pattern.compile("\\?([1-9][0-9]*)");
    enum BindStyle { MYBATIS_OR_JDBC, JPA_NATIVE, JPQL }
    private static final Pattern NUMERIC=Pattern.compile("[+-]?(?:[0-9]+(?:\\.[0-9]*)?|\\.[0-9]+)(?:[eE][+-]?[0-9]+)?");
    final List<String> tokens;
    final String safeSql;
    private SqlLexicalInput(List<String> tokens,String safeSql){this.tokens=Collections.unmodifiableList(new ArrayList<>(tokens));this.safeSql=safeSql;}
    /** JDBC 위치 인자는 토큰 순서를 보존하되 공개 SQL에는 원래 ?만 표시한다. */
    static boolean positional(String token){return token.startsWith("?@")&&token.length()>2;}
    static int position(String token){return positional(token)?Integer.parseInt(token.substring(2)):0;}
    static boolean literal(String token){return STRING.equals(token)||NUMBER.equals(token)||"NULL".equalsIgnoreCase(token)||"TRUE".equalsIgnoreCase(token)||"FALSE".equalsIgnoreCase(token);}
    /** ANSI 작은따옴표와 두 번의 따옴표 escape를 지원한다. 방언 의존 escape/인용 식별자/주석은 확정하지 않는다. */
    static SqlLexicalInput read(String text){return read(text,BindStyle.MYBATIS_OR_JDBC);}
    static SqlLexicalInput read(String text,BindStyle bindStyle){
        if(text==null)return null;
        if(text.length()>2048)throw new SqlAnalysisLimit("SQL_LENGTH_LIMIT",2048);
        if(text.contains("${"))return null;
        List<String> tokens=new ArrayList<>();StringBuilder safe=new StringBuilder();boolean gap=false;
        int i=0, position=0;
        while(i<text.length()){
            char c=text.charAt(i);
            if(Character.isWhitespace(c)){gap=true;i++;continue;}
            if(c==';'&&text.substring(i+1).trim().isEmpty())break;
            if(tokens.size()>=512)throw new SqlAnalysisLimit("SQL_TOKEN_LIMIT",512);
            String token;
            if(c=='\''){
                boolean closed=false;i++;
                while(i<text.length()){
                    char ch=text.charAt(i++);
                    // MySQL/PG의 escape 설정을 모르므로 백슬래시나 NUL의 의미를 추정하지 않는다.
                    if(ch=='\\'||ch==0)return null;
                    if(ch=='\''){
                        if(i<text.length()&&text.charAt(i)=='\''){i++;continue;}
                        closed=true;break;
                    }
                }
                if(!closed)return null;token=STRING;
            }else if(bindStyle!=BindStyle.MYBATIS_OR_JDBC&&(c==':'||c=='?'&&i+1<text.length()&&Character.isDigit(text.charAt(i+1)))){
                Matcher m=(c==':'?JPA_NAMED:JPA_POSITION).matcher(text).region(i,text.length());if(!m.lookingAt()||!WireNamePolicy.safe(m.group()))return null;
                if(c=='?'&&m.group(1).length()>8)return null;
                token=bindStyle==BindStyle.JPQL?m.group():c==':'?"#{"+m.group(1)+"}":"?@"+m.group(1);i=m.end();
                if(i<text.length()&&(Character.isLetterOrDigit(text.charAt(i))||text.charAt(i)=='_'))return null;
            }else if(c=='#'){
                Matcher m=BIND.matcher(text).region(i,text.length());if(!m.lookingAt())return null;token=m.group();i=m.end();
                if(!WireNamePolicy.safe(token))return null;
            }else if((c=='-'||c=='/')&&i+1<text.length()&&text.charAt(i+1)==(c=='-'?'-':'*'))return null;
            else if(c>='0'&&c<='9'||(c=='+'||c=='-')&&signedNumber(tokens,text,i)
                    ||c=='.'&&i+1<text.length()&&Character.isDigit(text.charAt(i+1))){
                Matcher m=NUMERIC.matcher(text).region(i,text.length());if(!m.lookingAt())return null;i=m.end();
                if(i<text.length()&&(Character.isLetterOrDigit(text.charAt(i))||text.charAt(i)=='_'||text.charAt(i)=='.'))return null;
                token=NUMBER;
            }else if(c>='A'&&c<='Z'||c>='a'&&c<='z'||c=='_'){
                Matcher m=IDENT.matcher(text).region(i,text.length());if(!m.lookingAt())return null;token=m.group();i=m.end();
                if(!WireNamePolicy.safe(token))return null;
            }else if(",.()=*<>?!+-/".indexOf(c)>=0){
                token=String.valueOf(c);i++;
                if(i<text.length()&&((c=='<'||c=='>'||c=='!')&&text.charAt(i)=='='||c=='<'&&text.charAt(i)=='>'))token+=text.charAt(i++);
                if(token.equals("!"))return null;
                if(token.equals("?"))token="?@"+(++position);
            }else return null;
            if(gap&&safe.length()>0)safe.append(' ');
            gap=false;
            safe.append(positional(token)?bindStyle==BindStyle.JPA_NATIVE?"#{position"+position(token)+"}":"?":token);
            tokens.add(token);
        }
        return tokens.isEmpty()?null:new SqlLexicalInput(tokens,safe.toString());
    }
    /** 연산자와 부호를 구분하되 기존 단일 음수 리터럴 토큰은 유지한다. */
    private static boolean signedNumber(List<String> tokens,String text,int index){
        if(index+1>=text.length()||!Character.isDigit(text.charAt(index+1))&&text.charAt(index+1)!='.')return false;
        if(tokens.isEmpty())return true;
        String previous=tokens.get(tokens.size()-1).toUpperCase(Locale.ROOT);
        return previous.matches("\\(|,|=|<>|!=|<=?|>=?|BETWEEN|AND|SELECT|[+*/-]");
    }
}
