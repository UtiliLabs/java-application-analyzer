package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.JavaDeclarationIndex.Unit;
import io.javaapplicationanalyzer.config.Settings;
import java.util.*;

/** 요청 데이터의 출처, 선언 타입 및 변환 상태. 실제 값은 저장하지 않는다. */
final class DataOrigin {
    enum Protection {
        ORIGINAL, PLAINTEXT, ENCODED, ENCRYPTED, DECRYPTED, HASHED, UNKNOWN, MASKED, TOKENIZED, CONDITIONAL, PARTIAL;
        boolean retainsClassification(){return exposed()||this==ENCRYPTED;}
        boolean exposed(){return this==ORIGINAL||this==ENCODED||this==DECRYPTED||this==PLAINTEXT;}
        boolean plainOrEncoded(){return this==ORIGINAL||this==ENCODED||this==PLAINTEXT;}
    }
    static final class PolicyExpectation {
        final String id;final Protection expected;
        PolicyExpectation(String id,Protection expected){this.id=Objects.requireNonNull(id);this.expected=Objects.requireNonNull(expected);}
        @Override public boolean equals(Object other){return other instanceof PolicyExpectation&&id.equals(((PolicyExpectation)other).id)&&expected==((PolicyExpectation)other).expected;}
        @Override public int hashCode(){return Objects.hash(id,expected);}
        String render(){return "USER-POLICY-"+id+" / 기대 "+expected+" / INFERRED 등록 정책; 실제 구현·보호 효과 미확인";}
    }
    final String path,type;
    final Protection state;
    final PolicyExpectation policy;
    /** 선언 원천 또는 지역 생성 객체의 실행별 불변 식별자. 표시 이름과 독립된다. */
    final Object identity;
    final Unit scope;
    final HttpRequestFact httpRequest;
    final JdbcApi.Prepared prepared;
    /** 직접 RequestBody 및 그 하위 객체만 복합 필드의 요청 원천으로 사용한다. */
    final boolean structured;
    // 응답 래퍼와 실제 스칼라 본문을 구별한다. 래퍼 자체를 개인정보 값으로 판정하지 않는다.
    final DataOrigin entityBody;
    /** 지역 생성 객체의 불변 필드 원천 스냅샷. null은 기존 스칼라/요청 DTO 모델이다. */
    final Map<String,DataOrigin> localFields;
    private final Map<String,DataOrigin> externalFields;
    final int arrayLength;
    final List<PrivacyClassifier.Match> privacy;
    final boolean personal;
    DataOrigin(String path,String type,Protection state,List<PrivacyClassifier.Match> privacy){
        this(path,type,state,privacy,null,false);
    }
    DataOrigin(String path,String type,Protection state,List<PrivacyClassifier.Match> privacy,PolicyExpectation policy,boolean structured){
        this(path,type,state,privacy,policy,structured,null);
    }
    DataOrigin(String path,String type,Protection state,List<PrivacyClassifier.Match> privacy,PolicyExpectation policy,boolean structured,DataOrigin entityBody){
        this(path,type,state,privacy,policy,structured,entityBody,null,null);
    }
    DataOrigin(String path,String type,Protection state,List<PrivacyClassifier.Match> privacy,PolicyExpectation policy,boolean structured,DataOrigin entityBody,Map<String,DataOrigin> fields,Unit scope){
        this(path,type,state,privacy,policy,structured,entityBody,fields,scope,new Object());
    }
    DataOrigin(String path,String type,Protection state,List<PrivacyClassifier.Match> privacy,PolicyExpectation policy,boolean structured,DataOrigin entityBody,Map<String,DataOrigin> fields,Unit scope,Object identity){
        this(path,type,state,privacy,policy,structured,entityBody,fields,scope,identity,-1);
    }
    DataOrigin(String path,String type,Protection state,List<PrivacyClassifier.Match> privacy,PolicyExpectation policy,boolean structured,DataOrigin entityBody,Map<String,DataOrigin> fields,Unit scope,Object identity,int arrayLength){
        this(path,type,state,privacy,policy,structured,entityBody,fields,scope,identity,arrayLength,false);
    }
    DataOrigin(String path,String type,Protection state,List<PrivacyClassifier.Match> privacy,PolicyExpectation policy,boolean structured,DataOrigin entityBody,Map<String,DataOrigin> fields,Unit scope,Object identity,int arrayLength,boolean heapView){
        this(path,type,state,privacy,policy,structured,entityBody,fields,scope,identity,arrayLength,heapView,false);
    }
    private DataOrigin(String path,String type,Protection state,List<PrivacyClassifier.Match> privacy,PolicyExpectation policy,boolean structured,DataOrigin entityBody,Map<String,DataOrigin> fields,Unit scope,Object identity,int arrayLength,boolean heapView,boolean external){
        this(path,type,state,privacy,policy,structured,entityBody,fields,scope,identity,arrayLength,heapView,external,null);
    }
    private DataOrigin(String path,String type,Protection state,List<PrivacyClassifier.Match> privacy,PolicyExpectation policy,boolean structured,DataOrigin entityBody,Map<String,DataOrigin> fields,Unit scope,Object identity,int arrayLength,boolean heapView,boolean external,JdbcApi.Prepared prepared){
        this.arrayLength=arrayLength;this.identity=identity;this.scope=scope;this.httpRequest=null;this.prepared=prepared;
        Map<String,DataOrigin> snapshot=fields==null?null:Collections.unmodifiableMap(heapView?fields:new LinkedHashMap<>(fields));
        this.localFields=external?null:snapshot;this.externalFields=external?snapshot:null;
        this.path=path;this.type=type;this.state=state;this.policy=policy;this.structured=structured;this.entityBody=entityBody;this.privacy=Collections.unmodifiableList(new ArrayList<>(privacy));
        this.personal=privacy.stream().anyMatch(match->match.status.equals("Y"));
    }
    DataOrigin(HttpRequestFact request){this.arrayLength=-1;this.identity=new Object();this.path="HTTP_REQUEST";this.type="java.net.http.HttpRequest";this.state=Protection.UNKNOWN;this.policy=null;this.structured=false;this.scope=null;this.entityBody=null;this.localFields=null;this.externalFields=null;this.privacy=Collections.emptyList();this.personal=false;this.httpRequest=request;this.prepared=null;}
    static DataOrigin prepared(JdbcApi.Prepared plan,Unit scope,String type){
        return new DataOrigin("PREPARED_STATEMENT",type,Protection.UNKNOWN,Collections.emptyList(),null,false,null,
                Collections.emptyMap(),scope,new Object(),-1,false,false,plan);
    }
    /** 응답 객체의 본문은 개별 원천으로 보존하되 객체 자체의 보호 상태는 확정하지 않는다. */
    DataOrigin asEntity(){return new DataOrigin(path,"org.springframework.http.ResponseEntity",Protection.UNKNOWN,Collections.emptyList(),null,false,this,null,scope,identity);}
    DataOrigin transformed(String type,Protection state){return new DataOrigin(path,type,state,privacy,policy,false,null,null,scope,identity);}
    /** 등록된 보호 효과는 미확인으로 유지하며 정책 기대값을 근거에 연결한다. */
    DataOrigin registered(Settings.TransformRule rule){return new DataOrigin(path,rule.returnType,Protection.UNKNOWN,privacy,new PolicyExpectation(rule.id,Protection.valueOf(rule.state)),false,null,null,scope,identity);}
    /** The descriptor does not retain the prior graph version. */
    DataOrigin heapView(Map<String,DataOrigin> slots){
        return new DataOrigin(path,type,state,privacy,policy,structured,null,slots,scope,identity,arrayLength,true,externalObject(),prepared);
    }
    /** 하나의 요청 필드 위치를 가리키는 추상 참조다. 실제 할당 타입과 null 여부는 별도로 판단한다. */
    DataOrigin externalObject(Map<String,DataOrigin> slots){
        return new DataOrigin(path,type,state,privacy,policy,structured,null,slots,scope,identity,-1,false,true);
    }
    boolean externalObject(){return externalFields!=null;}
    Map<String,DataOrigin> heapFields(){return externalObject()?externalFields:localFields;}
    boolean hasPolicy(){return policy!=null;}
    boolean retainsClassification(){return policy==null&&state.retainsClassification();}
    boolean exposed(){return policy==null&&state.exposed();}
    boolean plainOrEncoded(){return policy==null&&state.plainOrEncoded();}
    boolean personalPlaintext(){return personal&&policy==null&&(state==Protection.DECRYPTED||state==Protection.PLAINTEXT);}
    boolean knownNonPlaintext(){return policy==null&&(state==Protection.ENCRYPTED||state==Protection.HASHED
            ||state==Protection.MASKED||state==Protection.TOKENIZED);}
    String protection(){return state+(policy==null?"":" / "+policy.render());}
    static boolean scalarType(String type){return RuntimeTypeRelations.immutableScalar(type);}
    boolean localObject(){return localFields!=null||entityBody!=null&&entityBody.localFields!=null;}
    /** 불변 문자열 BodyPublisher만 지원하는 JDK 요청 스냅샷. 실제 URL 값은 보존하지 않는다. */
    static final class HttpRequestFact {
        final String verb,scheme,address;final DataOrigin url,body;final boolean hasBody;
        HttpRequestFact(String verb,String scheme,String address,DataOrigin url,DataOrigin body,boolean hasBody){
            this.verb=verb;this.scheme=scheme;this.address=address;this.url=url;this.body=body;this.hasBody=hasBody;
        }
    }
    static boolean same(DataOrigin a,DataOrigin b){if(a!=null&&b!=null&&(a.localObject()||b.localObject()||a.externalObject()||b.externalObject()))return equivalent(a,b);return a!=null&&b!=null&&a.identity==b.identity&&a.path.equals(b.path)&&a.type.equals(b.type)&&a.state==b.state&&Objects.equals(a.policy,b.policy)&&a.structured==b.structured&&a.httpRequest==b.httpRequest&&(!a.structured&&a.localFields==null||a.scope==b.scope)&&a.localFields==b.localFields&&(a.entityBody==null?b.entityBody==null:same(a.entityBody,b.entityBody))&&a.privacy.size()==b.privacy.size()&&a.privacy.stream().allMatch(x->b.privacy.stream().anyMatch(y->x.kind.equals(y.kind)&&x.rule.equals(y.rule)&&x.status.equals(y.status)));}
    static boolean equivalent(DataOrigin a,DataOrigin b){
        Deque<DataOrigin[]> pending=new ArrayDeque<>();pending.add(new DataOrigin[]{a,b});
        Map<DataOrigin,Set<DataOrigin>> seen=new IdentityHashMap<>();int steps=0;
        while(!pending.isEmpty()){
            DataOrigin[] pair=pending.removeFirst();a=pair[0];b=pair[1];
            if(a==b)continue;
            if(a==null||b==null||a.identity!=b.identity||!a.path.equals(b.path)||!a.type.equals(b.type)||a.state!=b.state||!Objects.equals(a.policy,b.policy)||a.scope!=b.scope||a.structured!=b.structured||a.httpRequest!=b.httpRequest||a.arrayLength!=b.arrayLength||a.privacy.size()!=b.privacy.size())return false;
            if(!seen.computeIfAbsent(a,k->Collections.newSetFromMap(new IdentityHashMap<DataOrigin,Boolean>())).add(b))continue;
            if(++steps>4096)return false;
            if(!a.privacy.stream().allMatch(x->pair[1].privacy.stream().anyMatch(y->x.kind.equals(y.kind)&&x.rule.equals(y.rule)&&x.status.equals(y.status))))return false;
            pending.add(new DataOrigin[]{a.entityBody,b.entityBody});
            if(a.externalObject()!=b.externalObject())return false;
            Map<String,DataOrigin> left=a.heapFields(),right=b.heapFields();
            if(left==null||right==null){if(left!=right)return false;continue;}
            if(!left.keySet().equals(right.keySet()))return false;
            for(String k:left.keySet())pending.add(new DataOrigin[]{left.get(k),right.get(k)});
        }
        return true;
    }
}
