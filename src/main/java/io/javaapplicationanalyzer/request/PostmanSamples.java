package io.javaapplicationanalyzer.request;

import java.util.*;
import static io.javaapplicationanalyzer.report.Json.object;

/**
 * 정적 분석에서 확정된 요청의 Postman Collection v2.1 구조를 만드는 출력 기반이다.
 * 요청을 호출하지 않으며 실제 인증정보, 운영 주소, 테스트 스크립트를 수집하지 않는다.
 * 호출자는 입력값이 마스킹된 합성 데이터인지 검증해야 한다.
 */
public final class PostmanSamples {
    private static final Set<String> METHODS = new HashSet<>(Arrays.asList(
            "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"));

    /** 정적 출력 도구이므로 인스턴스를 만들지 않는다. */
    private PostmanSamples() { }

    /** 분석된 API ID와 합성 요청을 연결한다. 아직 해석되지 않은 경로 변수는 환경 변수로 보존한다. */
    public static final class Request {
        public final String id, name, method, body;
        public final RequestSample.Url url;
        /** 매체를 구분한 합성 본문. 기존 JSON body 필드는 호환 목적으로 유지한다. */
        public final RequestPayload payload;
        public final Map<String,String> headerVariables;
        public final Map<String,String> fixedHeaders;

        /** 요청을 실행하지 않고 식별자, 메서드, 테스트 주소 및 합성 JSON 본문을 보존한다. */
        public Request(String id, String name, String method, RequestSample.Url url, String body) {
            this(id,name,method,url,body,Collections.emptyMap());
        }
        /** Header는 합성 변수명만 허용하고 실제 인증값은 보존하지 않는다. */
        public Request(String id,String name,String method,RequestSample.Url url,String body,Map<String,String> headers){
            this(id,name,method,url,body==null?null:RequestPayload.json(body),headers,Collections.emptyMap());
        }
        /** Form/Multipart를 포함한 합성 요청을 동일한 검증 경로에서 생성한다. */
        public static Request withPayload(String id,String name,String method,RequestSample.Url url,RequestPayload payload,Map<String,String> headers){return withPayload(id,name,method,url,payload,headers,Collections.emptyMap());}
        public static Request withPayload(String id,String name,String method,RequestSample.Url url,RequestPayload payload,Map<String,String> headers,Map<String,String> fixedHeaders){return new Request(id,name,method,url,payload,headers,fixedHeaders);}
        private Request(String id,String name,String method,RequestSample.Url url,RequestPayload payload,Map<String,String> headers,Map<String,String> fixedHeaders){
            this.headerVariables=Collections.unmodifiableMap(new LinkedHashMap<>(headers));for(Map.Entry<String,String> h:headerVariables.entrySet())if(!h.getKey().matches("[A-Za-z0-9][A-Za-z0-9_-]{0,79}")||!h.getValue().matches("header_[a-z0-9_]{1,80}"))throw new IllegalArgumentException("Header variable");
            RequestSample.validateFixedHeaders(this.headerVariables,fixedHeaders);
            this.fixedHeaders=Collections.unmodifiableMap(new LinkedHashMap<>(fixedHeaders));
            this.id = Objects.requireNonNull(id);
            this.name = Objects.requireNonNull(name);
            this.method = Objects.requireNonNull(method);
            this.url = Objects.requireNonNull(url);
            RequestSample.validateTemplate(method,url,this.headerVariables);
            this.payload=payload;
            this.body = payload==null?null:payload.json;
            if (!id.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,99}") || name.trim().isEmpty() || name.length() > 4096
                    || !METHODS.contains(method) || (body != null && (body.length() > 65536 || body.indexOf('\0') >= 0))) {
                throw new IllegalArgumentException("Postman 요청 입력 오류");
            }
            // 운영 주소가 기본 요청에 포함되지 않도록 생성기는 빈 테스트 환경 주소만 사용한다.
            if (!url.value.startsWith("{{baseUrl}}/") || !url.unresolved.contains("baseUrl")) {
                throw new IllegalArgumentException("Postman 요청에는 미설정 baseUrl이 필요합니다.");
            }
        }
    }

    /** Collection과 환경 변수 모델을 함께 보존한다. */
    public static final class Result {
        public final Map<String, Object> collection, environment;

        /** 두 출력에 같은 환경 변수 이름을 사용한다. */
        private Result(Map<String, Object> collection, Map<String, Object> environment) {
            this.collection = collection;
            this.environment = environment;
        }
    }

    /**
     * 확인된 요청만 ID 순으로 변환한다. 해석 불가 요청은 호출자가 별도 진단 레코드로 보존한다.
     * @param requests 합성 요청 목록
     * @return Collection/환경 JSON으로 직렬화할 구조
     */
    public static Result build(Collection<Request> requests) {return build(requests,io.javaapplicationanalyzer.report.ReportLanguage.of("ko"));}
    public static Result build(Collection<Request> requests,io.javaapplicationanalyzer.report.ReportLanguage lang) {
        return build(requests,lang,request->Collections.emptyList());
    }

    /** 보고서의 모듈·업무 분류를 같은 API ID의 실행 템플릿과 결합한다. */
    public static Result build(Collection<Request> requests,io.javaapplicationanalyzer.report.ReportLanguage lang,
            java.util.function.Function<Request,List<String>> folders) {
        return build(requests,lang,folders,request->request.id+" - "+request.name,request->"");
    }

    /** 목록용 이름과 안정 식별자를 분리한 Collection을 만든다. */
    public static Result build(Collection<Request> requests,io.javaapplicationanalyzer.report.ReportLanguage lang,
            java.util.function.Function<Request,List<String>> folders,java.util.function.Function<Request,String> labels,
            java.util.function.Function<Request,String> moduleEvidence) {
        List<Request> sorted = new ArrayList<>(requests);
        sorted.sort(Comparator.comparing(r -> r.id));
        Set<String> seen = new HashSet<>();
        Set<String> variables = new TreeSet<>();
        variables.add("baseUrl");
        List<Object> items = new ArrayList<>();
        Map<List<String>,List<Object>> groups=new LinkedHashMap<>();
        for (Request r : sorted) {
            if (!seen.add(r.id)) throw new IllegalArgumentException("중복 API ID");
            variables.addAll(r.url.unresolved);
            // 실행 가능한 스크립트나 자동 인증 동작을 생성하지 않는다. 모든 호출은 사용자의 검토 대상이다.
            List<Object> headers = new ArrayList<>();
            for(Map.Entry<String,String> h:r.headerVariables.entrySet()){variables.add(h.getValue());headers.add(object("key",h.getKey(),"value","{{"+h.getValue()+"}}"));}
            for(Map.Entry<String,String> h:r.fixedHeaders.entrySet())headers.add(object("key",h.getKey(),"value",h.getValue()));
            String module=moduleEvidence.apply(r);
            String description="API ID: "+r.id+" / "+lang.text("합성 요청. 테스트 주소·인증·업무 데이터 및 호출 부작용을 확인하세요.");
            if(!module.isEmpty())description+="\n"+module;
            Map<String, Object> request = object("method",r.method,"url",r.url.value,"header",headers,"description",description);
            if(r.payload!=null){
                if(RequestPayload.JSON.equals(r.payload.mediaType)){
                    headers.add(object("key","Content-Type","value",RequestPayload.JSON));
                    request.put("body",object("mode","raw","raw",r.body,"options",object("raw",object("language","json"))));
                }else{
                    boolean form=RequestPayload.FORM.equals(r.payload.mediaType);List<Object> parts=new ArrayList<>();
                    for(int i=0;i<r.payload.parts.size();i++){RequestPayload.Part p=r.payload.parts.get(i);if(p.file)parts.add(object("key",p.name,"type","file","src",r.payload.fileName(r.id,i),"contentType","text/plain","description",lang.text("합성 파일을 선택하고 테스트 조건을 확인하세요.")));else parts.add(object("key",p.name,"type","text","value",p.value));}
                    if(form){headers.add(object("key","Content-Type","value",RequestPayload.FORM));request.put("body",object("mode","urlencoded","urlencoded",parts));}
                    else request.put("body",object("mode","formdata","formdata",parts)); // 클라이언트가 multipart boundary를 생성한다.
                }
            }
            Map<String,Object> item=object("name",labels.apply(r),"request",request);
            List<Object> current=items;
            List<String> path=folders.apply(r);
            for(int level=1;level<=path.size();level++){
                List<String> prefix=new ArrayList<>(path.subList(0,level));
                List<Object> child=groups.get(prefix);
                if(child==null){
                    child=new ArrayList<>();
                    current.add(object("name",path.get(level-1),"item",child));
                    groups.put(prefix,child);
                }
                current=child;
            }
            current.add(item);
        }
        List<Object> collectionVariables = new ArrayList<>();
        List<Object> environmentVariables = new ArrayList<>();
        for (String variable : variables) {
            collectionVariables.add(object("key", variable, "value", "", "type", "string"));
            environmentVariables.add(object("key", variable, "value", "", "enabled", true));
        }
        Map<String, Object> info = object("name", lang.text("JAA API 테스트 샘플"), "schema", "https://schema.getpostman.com/json/collection/v2.1.0/collection.json",
                "description", lang.text("실제 호출 검증을 수행하지 않은 합성 요청입니다. 운영 서버에 사용하지 마세요."));
        return new Result(object("info", info, "item", items, "variable", collectionVariables),
                object("name", lang.text("JAA 테스트 환경"), "values", environmentVariables));
    }
}
