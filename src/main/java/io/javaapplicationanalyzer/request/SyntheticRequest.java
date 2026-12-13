package io.javaapplicationanalyzer.request;

import java.util.*;

/** 요청 선언과 합성값을 매체별 출력 형식과 독립적으로 보존한다. */
public final class SyntheticRequest {
    public final String id, declaration, method, path, testBase;
    public final Map<String,String> pathValues, headers;
    public final Map<String,String> fixedHeaders;
    public final Map<String,List<String>> queryValues;
    public final RequestPayload payload;
    public final Object jsonBody;
    public final boolean eligible, showPayload, conflicting;

    public SyntheticRequest(String id,String declaration,String method,String path,String testBase,
            Map<String,String> pathValues,Map<String,List<String>> queryValues,Map<String,String> headers,
            RequestPayload payload,Object jsonBody,boolean eligible,boolean showPayload){
        this(id,declaration,method,path,testBase,pathValues,queryValues,headers,Collections.emptyMap(),payload,jsonBody,eligible,showPayload);
    }
    public SyntheticRequest(String id,String declaration,String method,String path,String testBase,
            Map<String,String> pathValues,Map<String,List<String>> queryValues,Map<String,String> headers,Map<String,String> fixedHeaders,
            RequestPayload payload,Object jsonBody,boolean eligible,boolean showPayload){
        this(id,declaration,method,path,testBase,copy(pathValues),copyLists(queryValues),copy(headers),copy(fixedHeaders),payload,
                io.javaapplicationanalyzer.model.FrozenValues.json(jsonBody),eligible,showPayload,false);
    }

    private SyntheticRequest(String id,String declaration,String method,String path,String testBase,
            Map<String,String> pathValues,Map<String,List<String>> queryValues,Map<String,String> headers,Map<String,String> fixedHeaders,
            RequestPayload payload,Object jsonBody,boolean eligible,boolean showPayload,boolean conflicting){
        this.id=id;this.declaration=declaration;this.method=method;this.path=path;this.testBase=testBase;
        this.pathValues=pathValues;this.queryValues=queryValues;this.headers=headers;
        this.fixedHeaders=fixedHeaders;
        this.payload=payload;this.jsonBody=jsonBody;this.eligible=eligible&&!("HEAD".equals(method)&&(payload!=null||jsonBody!=null));this.showPayload=showPayload;this.conflicting=conflicting;
    }

    public SyntheticRequest conflict(){
        return new SyntheticRequest(id,declaration,method,path,testBase,pathValues,queryValues,headers,fixedHeaders,payload,jsonBody,eligible,showPayload,true);
    }
    public SyntheticRequest manual(){
        return new SyntheticRequest(id,declaration,method,path,testBase,pathValues,queryValues,headers,fixedHeaders,payload,jsonBody,false,showPayload,conflicting);
    }
    /** 인증값은 사용자 변수로만 받는다. 이미 선언된 헤더와 충돌하지 않는다. */
    public SyntheticRequest credentialHeader(String name){
        Map<String,String> merged=new LinkedHashMap<>(headers);
        Map<String,String> fixed=new LinkedHashMap<>(fixedHeaders);
        boolean conflictingCredential=fixed.keySet().removeIf(key->key.equalsIgnoreCase(name));
        if(!merged.keySet().stream().anyMatch(key->key.equalsIgnoreCase(name))){
            String variable="header_"+name.toLowerCase(Locale.ROOT).replace('-','_');
            if(merged.containsValue(variable))return manual();
            merged.put(name,variable);
        }
        return new SyntheticRequest(id,declaration,method,path,testBase,pathValues,queryValues,copy(merged),copy(fixed),payload,jsonBody,eligible&&!conflictingCredential,showPayload,conflicting);
    }

    private static <T> Map<String,T> copy(Map<String,T> source){
        return Collections.unmodifiableMap(new LinkedHashMap<>(source));
    }

    private static Map<String,List<String>> copyLists(Map<String,List<String>> source){
        Map<String,List<String>> result=new LinkedHashMap<>();
        source.forEach((k,v)->result.put(k,Collections.unmodifiableList(new ArrayList<>(v))));
        return Collections.unmodifiableMap(result);
    }
}
