package io.javaapplicationanalyzer.model;

import java.util.*;

/** 값과 선언 위치를 보존하는 정적 라우팅 조건. 빈 값은 해석 미확정이다. */
public final class RouteCondition {
    public enum Match { PRESENT, ABSENT, EQUAL, DIFFERENT, UNKNOWN }
    public final String kind,value,level,evidence;
    public final String credentialInput;
    public final String input;
    public final Match match;
    public RouteCondition(String kind,String value,String level,String evidence){
        this(kind,value,level,evidence,"");
    }
    public RouteCondition(String kind,String value,String level,String evidence,String credentialInput){
        this(kind,value,level,evidence,credentialInput,"",Match.UNKNOWN);
    }
    public RouteCondition(String kind,String value,String level,String evidence,String credentialInput,String input,Match match){
        this.kind=kind;this.value=value;this.level=level;this.evidence=evidence;
        this.credentialInput=credentialInput;
        this.input=input;
        this.match=match;
    }
    /** params는 Servlet 파라미터 조건이며 전송 위치는 실제 바인딩에서 선택한다. */
    public String location(){return kind.equals("params")?"parameter":kind.equals("headers")?"header":"";}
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
            if(!condition.input.isEmpty()){
                fact.put("input",condition.input);
                fact.put("match",condition.match.name());
            }
            facts.add(fact);
        }
        return facts;
    }
}
