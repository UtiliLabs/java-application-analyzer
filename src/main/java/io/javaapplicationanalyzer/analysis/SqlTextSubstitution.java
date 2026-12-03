package io.javaapplicationanalyzer.analysis;


import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.SqlBinding;
import java.util.LinkedHashSet;
import java.util.Set;
import java.util.regex.Pattern;

/** MyBatis 문자열 치환과 값 바인딩을 분리한다. OGNL을 실행하거나 SQL을 재구성하지 않는다. */
final class SqlTextSubstitution {
    static final String ROLE="문자열 치환";
    private static final Pattern PARAM=Pattern.compile("[A-Za-z_][A-Za-z0-9_]*(?:\\.[A-Za-z_][A-Za-z0-9_]*){0,6}");
    private SqlTextSubstitution(){}
    /** 이스케이프된 시작/종료 문자를 제외한 닫힌 치환 토큰만 후보로 취급한다. */
    static boolean hasToken(String sql){return !tokens(sql).isEmpty();}
    /** 정적 이름/속성 경로만 연결하며 복합 OGNL 표현과 실제 값은 저장하지 않는다. */
    static void collect(SemanticEntry row,String sql,String condition){
        for(String name:tokens(sql)){
            row.mapperSubstitutionPresent=true;
            if(PARAM.matcher(name).matches()&&WireNamePolicy.safe(name)){
                if(row.sqlBindings.stream().noneMatch(b->b.role.equals(ROLE)&&b.parameter.equals(name)&&b.condition.equals(condition)))
                    row.sqlBindings.add(new SqlBinding("SQL 텍스트",name,ROLE,condition));
            }else row.mapperSubstitutionUnsupported=true;
        }
    }
    /** A negative result is evidence only if the entire bounded token stream was scanned. */
    static boolean fullyScanned(String sql){return sql!=null&&sql.length()<=8192&&scan(sql).complete;}
    private static final class Scan {
        final Set<String> tokens=new LinkedHashSet<>();boolean complete=true;
    }
    private static Set<String> tokens(String sql){return scan(sql).tokens;}
    private static Scan scan(String sql){
        Scan result=new Scan();
        for(int cursor=0;cursor<sql.length();){
            int start=sql.indexOf("${",cursor);if(start<0)break;
            cursor=start+2;if(start>0&&sql.charAt(start-1)=='\\')continue;
            int end=sql.indexOf('}',cursor);
            while(end>=0&&sql.charAt(end-1)=='\\')end=sql.indexOf('}',end+1);
            if(end<0){result.complete=false;break;}
            // 복합식은 위험 후보 여부만 표시한다. 값 또는 표현 원문을 보존하지 않는다.
            String name=sql.substring(cursor,end);result.tokens.add(PARAM.matcher(name).matches()?name:"");cursor=end+1;
        }
        return result;
    }
}
