package io.javaapplicationanalyzer.model;

import java.util.*;

/** 로컬 명세의 인증 선언. 실제 자격증명과 운영 인증 상태를 보관하지 않는다. */
public final class SpecSecurity {
    public final String evidence,scope;
    public final boolean resolved;
    public final Map<String,Object> schemes;
    public final List<Map<String,List<String>>> alternatives;
    private final List<SpecSecurity> declarations;
    private final boolean absent;

    public SpecSecurity(String evidence,String scope,boolean resolved,Map<String,Object> schemes,List<Map<String,List<String>>> alternatives){
        this(evidence,scope,resolved,schemes,alternatives,Collections.emptyList(),false);
    }
    private SpecSecurity(String evidence,String scope,boolean resolved,Map<String,Object> schemes,List<Map<String,List<String>>> alternatives,
                         List<SpecSecurity> declarations,boolean absent){
        this.evidence=evidence;
        this.scope=scope;
        this.resolved=resolved;
        this.declarations=FrozenValues.list(declarations);
        this.absent=absent;
        this.schemes=FrozenValues.jsonMap(schemes);
        List<Map<String,List<String>>> requirements=new ArrayList<>();
        for(Map<String,List<String>> alternative:alternatives){
            Map<String,List<String>> entry=new LinkedHashMap<>();
            alternative.forEach((name,scopes)->entry.put(name,FrozenValues.list(scopes)));
            requirements.add(FrozenValues.map(entry));
        }
        this.alternatives=FrozenValues.list(requirements);
    }
    public static SpecSecurity absent(String evidence){
        return new SpecSecurity(evidence,"ABSENT",true,Collections.emptyMap(),Collections.emptyList(),Collections.emptyList(),true);
    }
    /** 문서별 근거를 보존하고 실행 계약이 모두 같은 경우에만 대표 구조를 사용한다. */
    public static SpecSecurity reconcile(List<SpecSecurity> sources){
        SpecSecurity first=sources.get(0);
        boolean same=first.resolved&&sources.stream().allMatch(s->s.resolved&&s.absent==first.absent&&s.meaning().equals(first.meaning()));
        return new SpecSecurity(first.evidence,"MULTIPLE",same,same?first.schemes:Collections.emptyMap(),
                same?first.alternatives:Collections.emptyList(),sources,same&&first.absent);
    }
    private Set<Set<Map<String,Object>>> meaning(){
        Set<Set<Map<String,Object>>> result=new HashSet<>();
        for(Map<String,List<String>> alternative:alternatives){
            Set<Map<String,Object>> group=new HashSet<>();
            for(String id:alternative.keySet()){
                @SuppressWarnings("unchecked")
                Map<String,Object> scheme=new LinkedHashMap<>((Map<String,Object>)schemes.get(id));
                scheme.remove("x-jaa-declaration-name");
                group.add(scheme);
            }
            result.add(group);
        }
        return result;
    }

    public boolean requiresAuthentication(){return resolved&&!alternatives.isEmpty()&&alternatives.stream().noneMatch(Map::isEmpty);}

    public String status(){
        if(!resolved)return "UNRESOLVED";
        if(absent)return "ABSENT";
        if(alternatives.isEmpty())return "NONE_DECLARED";
        if(alternatives.stream().allMatch(Map::isEmpty))return "NONE_DECLARED";
        return requiresAuthentication()?"REQUIRED":"OPTIONAL";
    }

    public Map<String,Object> json(){
        Map<String,Object> result=new LinkedHashMap<>();
        result.put("status",status());
        result.put("scope",scope);
        result.put("evidence",evidence);
        result.put("schemes",schemes);
        result.put("alternatives",alternatives);
        if(!declarations.isEmpty()){
            List<Map<String,Object>> sources=new ArrayList<>();
            for(SpecSecurity declaration:declarations)sources.add(declaration.json());
            result.put("declarations",sources);
        }
        return result;
    }
}
