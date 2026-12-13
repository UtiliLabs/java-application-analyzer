package io.javaapplicationanalyzer.model;

import java.util.*;

/** 로컬 명세의 인증 선언. 실제 자격증명과 운영 인증 상태를 보관하지 않는다. */
public final class SpecSecurity {
    public enum Comparison { ABSENT, COMPATIBLE, UNKNOWN, CONFLICT }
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
                scheme.put("requiredScopes",new TreeSet<>(alternative.get(id)));
                group.add(scheme);
            }
            result.add(group);
        }
        return result;
    }

    public boolean requiresAuthentication(){return resolved&&!alternatives.isEmpty()&&alternatives.stream().noneMatch(Map::isEmpty);}

    /** Compare only explicit compatible credential transports and unconditional scope requirements. */
    public Comparison compare(String authentication,String permission,Set<String> inputs){
        if(absent)return Comparison.ABSENT;
        if(!resolved||authentication.isEmpty()||permission.contains("판단 불가"))return Comparison.UNKNOWN;
        boolean open=authentication.equals("인증 불필요")&&permission.equals("전체 허용");
        if(open)return requiresAuthentication()?Comparison.CONFLICT:Comparison.COMPATIBLE;
        if(status().equals("NONE_DECLARED"))return Comparison.CONFLICT;
        if(alternatives.isEmpty()||authentication.contains(" / "))return Comparison.UNKNOWN;
        boolean matched=false,unmatched=false,unknown=false;
        for(Map<String,List<String>> alternative:alternatives){
            if(alternative.isEmpty()){unknown=true;continue;}
            boolean conflict=false,unresolved=false;
            for(Map.Entry<String,List<String>> requirement:alternative.entrySet()){
                Object definition=schemes.get(requirement.getKey());
                if(!(definition instanceof Map))return Comparison.UNKNOWN;
                Comparison match=credential(authentication,permission,inputs,(Map<?,?>)definition,requirement.getValue());
                conflict|=match==Comparison.CONFLICT;
                unresolved|=match==Comparison.UNKNOWN;
            }
            if(conflict)unmatched=true;
            else if(unresolved)unknown=true;
            else matched=true;
        }
        if(unknown||matched&&unmatched)return Comparison.UNKNOWN;
        return matched?Comparison.COMPATIBLE:Comparison.CONFLICT;
    }
    private static Comparison credential(String authentication,String permission,Set<String> inputs,Map<?,?> scheme,List<String> scopes){
        String type=String.valueOf(scheme.get("type"));
        boolean oauth=authentication.startsWith("OAuth 2.0");
        switch(type){
            case "http":
                if("basic".equals(scheme.get("scheme")))return authentication.equals("HTTP Basic")?Comparison.COMPATIBLE:Comparison.CONFLICT;
                return oauth||authentication.equals("JWT")?Comparison.COMPATIBLE:Comparison.CONFLICT;
            case "apiKey":
                if(!authentication.equals("API Key"))return Comparison.CONFLICT;
                String input=scheme.get("in")+"."+scheme.get("name");
                return inputs.stream().anyMatch(p->p.equals(input)||p.startsWith("header.")&&p.equalsIgnoreCase(input))
                        ?Comparison.COMPATIBLE:inputs.isEmpty()?Comparison.UNKNOWN:Comparison.CONFLICT;
            case "oauth2":case "openIdConnect":
                if(!oauth&&!(type.equals("openIdConnect")&&authentication.contains("OIDC")))return Comparison.UNKNOWN;
                if(scopes.isEmpty())return Comparison.COMPATIBLE;
                if(permission.contains(" OR "))return Comparison.UNKNOWN;
                for(String scope:scopes)if(!Arrays.asList(permission.replace("(","").replace(")","").split(" AND ")).contains("SCOPE_"+scope))return Comparison.UNKNOWN;
                return Comparison.COMPATIBLE;
            default:return Comparison.UNKNOWN;
        }
    }

    /** OAuth 계열의 운영 URL을 내보낼 수 없어 선언 근거에만 보존한다. */
    public boolean standardProjection(){
        return resolved&&!absent&&schemes.values().stream().allMatch(value->value instanceof Map
                &&Arrays.asList("http","apiKey").contains(((Map<?,?>)value).get("type")));
    }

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
