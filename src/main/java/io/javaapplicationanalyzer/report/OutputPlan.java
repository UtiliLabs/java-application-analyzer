package io.javaapplicationanalyzer.report;

import java.util.*;

/** 산출물 선택을 분석 범위와 분리한다. 선택하지 않은 출력 때문에 분석 자체를 생략하지 않는다. */
public final class OutputPlan {
    public static final Set<String> FORMATS=Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList("xlsx","json","postman","openapi","html")));
    public static final Set<String> REPORTS=Collections.unmodifiableSet(new LinkedHashSet<>(Arrays.asList("api","db","flow","security","privacy","diagnostics")));
    public final Set<String> formats,reports;
    /** 기본은 Excel API 통합 분석·JSON·Postman·OpenAPI이다. */
    public OutputPlan(String format,String report){formats=parse(format==null?"xlsx,json,postman,openapi":format,FORMATS,false);reports=parse(report==null?"all":report,REPORTS,true);}
    /** 알 수 없는 형식, 빈 토큰을 거부하며 중복은 제거한다. */
    private static Set<String> parse(String raw,Set<String> allowed,boolean all){Set<String> values=new LinkedHashSet<>();for(String item:raw.split(",",-1)){String key=item.trim().toLowerCase(Locale.ROOT);if(all&&key.equals("all")){values.addAll(allowed);continue;}if(!allowed.contains(key))throw new IllegalArgumentException("출력 선택 오류");values.add(key);}return Collections.unmodifiableSet(values);}
    /** 선택한 상세 시트와 필수 진단을 반환한다. 보호정보는 API/흐름/보안 시트에서 확인한다. */
    public boolean sheet(String name){switch(name){case "API 상세":return reports.contains("api")||reports.contains("privacy");case "DB·SQL":return reports.contains("db");case "데이터·호출 흐름":return reports.contains("flow")||reports.contains("privacy");case "보안 진단":return reports.contains("security")||reports.contains("privacy");case "분석 진단":return true;default:return false;}}
}
