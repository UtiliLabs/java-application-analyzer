package io.javaapplicationanalyzer.report;

import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.request.*;
import java.util.*;
import java.util.function.Supplier;

/** 하나의 합성 요청 사실에서 안전 검증된 보고서 및 실행 템플릿을 투영한다. */
public final class RequestProjection {
    private static final List<String> REQUEST_OUTPUT_FIELDS=Arrays.asList("CALL_READY","CALL_BODY","CALL_URL","POSTMAN_ID","CURL","RESPONSE_SAMPLE");
    private final SyntheticRequest source;
    public final PostmanSamples.Request postman;
    public final RequestPayload payload;
    private final String url,posix,powershell,body;
    private final boolean failed,filePayload,bodyTooLong;

    public RequestProjection(SyntheticRequest source){
        this.source=source;
        PostmanSamples.Request request=null;
        String address=null,unix=null,windows=null;
        boolean error=false,files=false;
        RequestPayload rendered=source.payload;
        boolean bodyRejected=false;
        if(source.eligible&&source.jsonBody!=null){
            try{rendered=RequestPayload.jsonSample(source.jsonBody);}
            catch(IllegalArgumentException invalid){bodyRejected=true;}
        }
        bodyTooLong=bodyRejected;
        payload=source.eligible?rendered:null;
        body=source.showPayload?(source.eligible?"":"부분 합성 후보 — 실행 요청 미생성\n")+source.payload.display(source.id):null;
        try{
            RequestSample.Url template=RequestSample.buildUrl(null,source.path,source.pathValues,source.queryValues);
            RequestSample.Url target=RequestSample.buildUrl(source.testBase,source.path,source.pathValues,source.queryValues);
            address=target.value;
            if(source.eligible&&!bodyRejected&&!source.conflicting&&template.unresolved.size()==1&&!source.method.equals("ANY")){
                unix=RequestSample.curlPayload(source.method,target,payload,source.headers,source.fixedHeaders,source.id,false);
                windows=RequestSample.curlPayload(source.method,target,payload,source.headers,source.fixedHeaders,source.id,true);
                request=PostmanSamples.Request.withPayload(source.id,source.declaration,source.method,template,payload,source.headers,source.fixedHeaders);
                files=payload!=null&&!payload.files(source.id).isEmpty();
            }
        }catch(IllegalArgumentException invalid){
            error=true;
        }
        url=address;posix=unix;powershell=windows;postman=request;filePayload=files;failed=error;
    }

    public void apply(Row row){
        if(body!=null)row.put("CALL_BODY",body);
        if(url!=null)row.put("CALL_URL",url);
        if(failed){
            row.put("CALL_READY","호출 샘플 생성 불가 — 동적 경로/주소/요청 제한 확인");
            return;
        }
        if(bodyTooLong)ready(row,"합성 본문 제한 초과 또는 매체 구성 미해결");
        ready(row,"테스트 주소·인증·업무값 확인 필요. GET 포함 부작용 확인. 합성 샘플");
        if(postman==null){
            if("HEAD".equals(source.method)&&(source.jsonBody!=null||source.payload!=null))ready(row,"HEAD 요청 본문 미지원 — Postman/cURL 미생성");
            else if(!source.conflicting)ready(row,"완전한 요청 구성 미해결 — Postman/cURL 미생성");
            return;
        }
        row.put("POSTMAN_ID",source.id);
        row.put("CURL",posix);
        row.add("CURL",powershell);
        if(url.contains("{{")||!postman.headerVariables.isEmpty())
            ready(row,"cURL 템플릿: 미설정 주소/Header 변수 치환 및 인용 검토 후 실행");
        if(filePayload)ready(row,"생성된 합성 요청 파일이 있는 출력 디렉터리에서 실행; Postman 파일 항목은 직접 선택");
    }
    private static void ready(Row row,String message){
        if(!row.items("CALL_READY").contains(message))row.add("CALL_READY",message);
    }

    /** 기존 요청·응답 샘플 열의 서식을 출력 시점에 한 번 적용한다. */
    public static void applySamples(Row row,RequestProjection request){
        if(row.requestStructure!=null){
            String json=request==null||request.payload==null?null:request.payload.json;
            row.put("CALL_BODY",json==null?Json.text(row.requestStructure):json);
        }
        if(request!=null){
            row.requestPayload=request.payload;
            request.apply(row);
        }
        if(row.responseStructure!=null&&(row.apiBoundary==null||row.apiBoundary.responseBody!=io.javaapplicationanalyzer.model.ApiBoundary.Body.NONE&&row.apiBoundary.responseBody!=io.javaapplicationanalyzer.model.ApiBoundary.Body.UNKNOWN))row.put("RESPONSE_SAMPLE",Json.text(row.responseStructure));
        if(row.specParameters.isEmpty()&&row.get("ROW_TYPE").equals("API"))
            row.specParameters.addAll(OpenApiSamples.parameters(row.fieldFacts));
        // 레거시 행을 다시 투영할 때도 형식별 필드 순서를 유지한다.
        for(String key:REQUEST_OUTPUT_FIELDS){
            List<String> values=new ArrayList<>(row.items(key));
            row.remove(key);
            for(String value:values)row.add(key,value);
        }
    }

    /** 공개 호환 필드는 최초 조회 전까지 형식별 객체를 만들지 않는다. */
    public static final class Publication {
        private final Map<SyntheticRequest,RequestProjection> prepared=new IdentityHashMap<>();
        private final Supplier<List<SyntheticRequest>> sources;
        private List<PostmanSamples.Request> values;
        public Publication(Supplier<List<SyntheticRequest>> sources){this.sources=sources;}

        private synchronized RequestProjection forSource(SyntheticRequest request){
            return request==null?null:prepared.computeIfAbsent(request,RequestProjection::new);
        }
        public void apply(Row row){
            applySamples(row,forSource(row.syntheticRequest()));
            TestCasePlan.populate(row);
        }
        private synchronized List<PostmanSamples.Request> getValues(){
            if(values==null){
                values=new ArrayList<>();
                for(SyntheticRequest source:sources.get()){
                    RequestProjection request=forSource(source);
                    if(request.postman!=null)values.add(request.postman);
                }
            }
            return values;
        }
        public List<PostmanSamples.Request> requests(){
            return Collections.unmodifiableList(new AbstractList<PostmanSamples.Request>(){
                @Override public PostmanSamples.Request get(int index){return getValues().get(index);}
                @Override public int size(){return getValues().size();}
            });
        }
    }
}
