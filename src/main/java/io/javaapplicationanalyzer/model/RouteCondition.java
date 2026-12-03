package io.javaapplicationanalyzer.model;

import java.util.*;

/** 값과 선언 위치를 보존하는 정적 라우팅 조건. 빈 값은 해석 미확정이다. */
public final class RouteCondition {
    public final String kind,value,level,evidence;
    public final String credentialInput;
    public RouteCondition(String kind,String value,String level,String evidence){
        this(kind,value,level,evidence,"");
    }
    public RouteCondition(String kind,String value,String level,String evidence,String credentialInput){
        this.kind=kind;this.value=value;this.level=level;this.evidence=evidence;
        this.credentialInput=credentialInput;
    }
    public static List<Map<String,Object>> json(List<RouteCondition> conditions){
        List<Map<String,Object>> facts=new ArrayList<>();
        for(RouteCondition condition:conditions){
            Map<String,Object> fact=new LinkedHashMap<>();
            fact.put("kind",condition.kind);
            fact.put("level",condition.level);
            fact.put("evidence",condition.evidence);
            fact.put("state",!condition.credentialInput.isEmpty()?"PROTECTED":condition.value.isEmpty()?"UNRESOLVED":"DECLARED");
            if(!condition.credentialInput.isEmpty())fact.put("credentialInput",condition.credentialInput);
            if(!condition.value.isEmpty())fact.put("value",condition.value);
            facts.add(fact);
        }
        return facts;
    }
}
