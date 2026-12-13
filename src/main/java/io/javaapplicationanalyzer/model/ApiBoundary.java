package io.javaapplicationanalyzer.model;

import java.util.*;

/** API의 직접 선언에서 얻은 경계 근거. 공개 출력의 안정 ID와 독립적이다. */
public final class ApiBoundary {
    public enum Body { NONE, SCALAR, ARRAY, OBJECT, DYNAMIC, FILE, VIEW, UNKNOWN }

    public final String location, name, authentication, permission;
    public final boolean requestResolved, responseResolved, noDirectDb, manualCall, csrfReview;
    public final boolean scalarCreditResolved;
    public final Body requestBody,responseBody;
    public final SpecSecurity.Comparison specComparison;
    public final Set<String> authenticationInputs;

    public ApiBoundary(String location, String name, boolean requestResolved, Body responseBody, boolean responseResolved, boolean noDirectDb) {
        this(location,name,requestResolved,Body.NONE,responseBody,responseResolved,false,noDirectDb,"","",false,false,Collections.emptySet(),SpecSecurity.Comparison.ABSENT);
    }

    private ApiBoundary(String location, String name, boolean requestResolved, Body requestBody,Body responseBody, boolean responseResolved,
                        boolean scalarCreditResolved, boolean noDirectDb,
                        String authentication, String permission, boolean manualCall, boolean csrfReview, Set<String> authenticationInputs,
                        SpecSecurity.Comparison specComparison) {
        this.location = location;
        this.name = name;
        this.requestResolved = requestResolved;
        this.requestBody = requestBody;
        this.responseBody = responseBody;
        this.responseResolved = responseResolved;
        this.scalarCreditResolved=scalarCreditResolved;
        this.noDirectDb = noDirectDb;
        this.authentication = authentication;
        this.permission = permission;
        this.manualCall = manualCall;
        this.csrfReview = csrfReview;
        this.authenticationInputs = FrozenValues.set(authenticationInputs);
        this.specComparison=specComparison;
    }

    public ApiBoundary access(String authentication, String permission, boolean manualCall, boolean csrfReview, Set<String> inputs) {
        return new ApiBoundary(location, name, requestResolved, requestBody,responseBody,responseResolved,scalarCreditResolved,noDirectDb,
                authentication, permission, manualCall, csrfReview, inputs,specComparison);
    }

    public ApiBoundary request(Body body){
        return new ApiBoundary(location,name,requestResolved,body,responseBody,responseResolved,scalarCreditResolved,noDirectDb,
                authentication,permission,manualCall,csrfReview,authenticationInputs,specComparison);
    }

    public ApiBoundary response(Body body,boolean resolved,boolean creditResolved){
        return new ApiBoundary(location,name,requestResolved,requestBody,body,resolved,creditResolved,noDirectDb,
                authentication,permission,manualCall,csrfReview,authenticationInputs,specComparison);
    }

    public ApiBoundary compareSpecification(SpecSecurity security){
        SpecSecurity.Comparison comparison=security==null?SpecSecurity.Comparison.ABSENT:security.compare(authentication,permission,authenticationInputs);
        boolean hold=manualCall||authentication.isEmpty()||permission.isEmpty()
                ||permission.equals("접근 차단")||comparison==SpecSecurity.Comparison.UNKNOWN||comparison==SpecSecurity.Comparison.CONFLICT;
        return new ApiBoundary(location,name,requestResolved,requestBody,responseBody,responseResolved,scalarCreditResolved,noDirectDb,
                authentication,permission,hold,csrfReview,authenticationInputs,comparison);
    }

    /** 구조화된 소스 근거와 실행 준비 상태를 JSON 기반 출력이 공유한다. */
    public Map<String,Object> json(){
        Map<String,Object> values=new LinkedHashMap<>();
        values.put("requestBody",requestBody.name());
        values.put("responseBody",responseBody.name());
        values.put("requestResolved",requestResolved);
        values.put("responseResolved",responseResolved);
        values.put("scalarCreditResolved",scalarCreditResolved);
        values.put("authentication",authentication);
        values.put("permission",permission);
        values.put("authenticationInputs",authenticationInputs);
        values.put("manualCall",manualCall);
        values.put("sourceSpecComparison",specComparison.name());
        return values;
    }
}
