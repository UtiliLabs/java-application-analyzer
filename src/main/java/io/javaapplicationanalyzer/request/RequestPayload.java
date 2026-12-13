package io.javaapplicationanalyzer.request;

import java.net.URLEncoder;
import java.io.UnsupportedEncodingException;
import java.util.*;
import io.javaapplicationanalyzer.model.WireShape;
import static io.javaapplicationanalyzer.report.Json.object;

/** 합성 요청의 매체별 본문 모델이다. 원본 데이터나 사용자 파일 경로를 읽지 않는다. */
public final class RequestPayload {
    public static final String JSON="application/json", FORM="application/x-www-form-urlencoded", MULTIPART="multipart/form-data";
    public final String mediaType;
    public final String json;
    public final List<Part> parts;

    /** 명시적인 바인딩 이름과 합성값을 보존한다. 파일은 제품에서 만드는 무해한 예제만 사용한다. */
    public static final class Part {
        public final String name,value;
        public final boolean file,required;
        public final Map<String,Object> schema;
        final WireShape shape;
        public Part(String name,String value,boolean file,boolean required,Map<String,Object> schema){
            this(name,value,file,required,schema,null);
        }
        public static Part declared(String name,String value,boolean file,boolean required,WireShape shape){
            return new Part(name,value,file,required,Collections.emptyMap(),Objects.requireNonNull(shape));
        }
        /** 바인딩 검증이 끝난 리터럴 값으로 본문 항목을 교체한다. */
        public Part withValue(String value){return new Part(name,value,file,required,schema,shape);}
        private Part(String name,String value,boolean file,boolean required,Map<String,Object> schema,WireShape shape){
            // multipart의 curl 인자 문법에 영향을 주는 이름은 임의로 보정하지 않고 차단한다.
            if(name==null||!name.matches("[A-Za-z0-9_][A-Za-z0-9_.-]{0,99}")||value==null||value.length()>8192||value.matches("(?s).*[\\p{Cntrl}].*"))throw new IllegalArgumentException("요청 본문 항목 제한");
            this.name=name;this.value=value;this.file=file;this.required=required;
            this.schema=io.javaapplicationanalyzer.model.FrozenValues.jsonMap(Objects.requireNonNull(schema));
            this.shape=shape;
            if(file&&!value.isEmpty())throw new IllegalArgumentException("파일 원본 값 사용 금지");
        }
    }
    private RequestPayload(String mediaType,String json,List<Part> parts){
        this.mediaType=mediaType;this.json=json;this.parts=Collections.unmodifiableList(new ArrayList<>(parts));
        if(json!=null&&(json.length()>65536||json.indexOf('\0')>=0))throw new IllegalArgumentException("합성 JSON 제한");
        if(parts.size()>256)throw new IllegalArgumentException("본문 항목 수 제한");
        if(FORM.equals(mediaType)&&parts.stream().anyMatch(p->p.file))throw new IllegalArgumentException("Form 파일 미지원");
        if(!JSON.equals(mediaType)&&parts.isEmpty())throw new IllegalArgumentException("본문 구성 미해결");
        if(MULTIPART.equals(mediaType))for(Part p:parts)if(!p.file&&!p.value.matches("[ -~]*"))throw new IllegalArgumentException("멀티파트 합성 문자열 인용 미해결");
        // 전체 인자 크기도 제한하여 무제한 요청·파일 생성을 방지한다.
        if(parts.stream().mapToLong(p->p.name.length()+p.value.length()+64L).sum()>65536)throw new IllegalArgumentException("본문 크기 제한");
    }
    public static RequestPayload json(String body){return new RequestPayload(JSON,Objects.requireNonNull(body),Collections.emptyList());}
    public static RequestPayload jsonSample(Object value){return json(io.javaapplicationanalyzer.report.Json.text(value));}
    public static RequestPayload form(List<Part> parts){return new RequestPayload(FORM,null,parts);}
    public static RequestPayload multipart(List<Part> parts){return new RequestPayload(MULTIPART,null,parts);}

    /** UTF-8 폼 인코딩. 키 반복 및 순서를 보존하며 원문 파일/값을 참조하지 않는다. */
    public String encodedForm(){
        if(!FORM.equals(mediaType))throw new IllegalStateException("Form 전용");
        List<String> pairs=new ArrayList<>();for(Part p:parts)pairs.add(encode(p.name)+"="+encode(p.value));String result=String.join("&",pairs);if(result.length()>65536)throw new IllegalArgumentException("Form 인코딩 크기 제한");return result;
    }
    private static String encode(String value){try{return URLEncoder.encode(value,"UTF-8");}catch(UnsupportedEncodingException impossible){throw new IllegalStateException(impossible);}}
    /** 안전한 제품 생성 파일명만 사용한다. 원본 소스의 파일 경로는 받지 않는다. */
    public String fileName(String id,int index){
        if(!id.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,99}"))throw new IllegalArgumentException("요청 ID");
        if(JSON.equals(mediaType))return id+"-request.json";
        if(FORM.equals(mediaType))return id+"-request.form";
        if(index<0||index>=parts.size()||!parts.get(index).file)throw new IllegalArgumentException("파일 항목");
        return id+"-part-"+(index+1)+".txt";
    }
    /** 별도 파일은 모두 합성 데이터이며 Postman/cURL과 동일한 이름을 사용한다. */
    public Map<String,String> files(String id){
        Map<String,String> out=new LinkedHashMap<>();if(JSON.equals(mediaType))out.put(fileName(id,0),json);else if(FORM.equals(mediaType))out.put(fileName(id,0),encodedForm());else for(int i=0;i<parts.size();i++)if(parts.get(i).file)out.put(fileName(id,i),"JAA synthetic upload sample\n");return out;
    }
    /** Excel 본문 샘플은 항목별 표시와 파일의 의미를 함께 제공한다. */
    public String display(String id){
        if(JSON.equals(mediaType))return json;
        List<String> lines=new ArrayList<>();lines.add(mediaType);
        for(int i=0;i<parts.size();i++){Part p=parts.get(i);lines.add(p.name+" = "+(p.file?"합성 파일: "+fileName(id,i):p.value));}return String.join("\n",lines);
    }
    /** OpenAPI의 정적 스키마 후보를 바인딩 타입별로 출력한다. 필수와 반복 이름을 분리한다. */
    public Map<String,Object> schema(){
        if(JSON.equals(mediaType))throw new IllegalStateException("JSON은 별도 구조 모델 사용");
        Map<String,Object> properties=new LinkedHashMap<>();Set<String> required=new LinkedHashSet<>();Map<String,Integer> counts=new HashMap<>();
        for(Part p:parts){counts.merge(p.name,1,Integer::sum);properties.putIfAbsent(p.name,p.shape==null?p.schema:OpenApiSamples.project(p.shape));if(p.required)required.add(p.name);}
        for(Map.Entry<String,Integer> c:counts.entrySet())if(c.getValue()>1&&!(properties.get(c.getKey()) instanceof Map&&"array".equals(((Map<?,?>)properties.get(c.getKey())).get("type"))))properties.put(c.getKey(),object("type","array","items",properties.get(c.getKey())));
        Map<String,Object> out=object("type","object","properties",properties);if(!required.isEmpty())out.put("required",new ArrayList<>(required));return out;
    }
}
