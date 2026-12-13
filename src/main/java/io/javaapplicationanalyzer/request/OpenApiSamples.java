package io.javaapplicationanalyzer.request;

import io.javaapplicationanalyzer.BuildInfo;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.FieldFact;
import io.javaapplicationanalyzer.model.WireShape;
import java.math.BigDecimal;
import java.util.*;
import io.javaapplicationanalyzer.model.SpecSecurity;
import io.javaapplicationanalyzer.model.SourceFile;
import io.javaapplicationanalyzer.model.SpecOperationFact;
import java.util.regex.*;
import static io.javaapplicationanalyzer.report.Json.object;

/** 정적 소스 선언을 OpenAPI 3.0 문서로 투영한다. 미확인 스키마와 응답은 확정하지 않는다. */
public final class OpenApiSamples {
    private static final Set<String> METHODS=new HashSet<>(Arrays.asList("GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS","TRACE"));
    private static final Pattern PATH=Pattern.compile("\\{([A-Za-z_][A-Za-z0-9_]*)\\}");
    private OpenApiSamples(){}
    /** 알려진 단순 Java 타입만 표준 타입으로 변환한다. 미해결 타입에는 이유를 기록한다. */
    public static Map<String,Object> scalarSchema(String type){return project(WireShape.scalar(type));}

    public static Map<String,Object> project(WireShape shape){
        if(shape.kind.isEmpty())return shape.defaultDeclared?object("x-jaa-unresolved-type",shape.unresolved,
                "x-jaa-default-unresolved",true):object("x-jaa-unresolved-type",shape.unresolved);
        Map<String,Object> schema=object("type",shape.kind);
        if(!shape.format.isEmpty())schema.put("format",shape.format);
        if(shape.element!=null)schema.put("items",project(shape.element));
        if(!shape.options.isEmpty()){schema.put("enum",shape.options);schema.put("x-jaa-confidence","INFERRED");}
        if(shape.safePatterns.size()==1)schema.put("pattern",shape.safePatterns.get(0));
        else if(shape.safePatterns.size()>1){
            List<Object> constraints=new ArrayList<>();
            for(String pattern:shape.safePatterns)constraints.add(object("pattern",pattern));
            schema.put("allOf",constraints);
        }
        applyLimits(schema,shape.constraints);
        if(shape.defaultDeclared)schema.put(shape.defaultValue==null?"x-jaa-default-unresolved":"default",
                shape.defaultValue==null?true:shape.defaultValue);
        return schema;
    }

    /** 숫자 범위와 크기 단위를 실제 선언 타입에 맞춰 적용한다. */
    private static void applyLimits(Map<String,Object> schema,List<WireShape.Constraint> constraints){
        String type=Objects.toString(schema.get("type"),"");
        boolean number=type.equals("integer")||type.equals("number");
        String size=type.equals("string")?"Length":type.equals("array")?"Items":type.equals("object")?"Properties":"";
        for(WireShape.Constraint limit:constraints){
            switch(limit.kind){
                case LOWER:case UPPER:
                    if(number){
                        boolean lower=limit.kind==WireShape.Limit.LOWER;
                        String key=lower?"minimum":"maximum",exclusive=lower?"exclusiveMinimum":"exclusiveMaximum";
                        Object value=schema.get(key);
                        int comparison=value==null?0:limit.value.compareTo(new BigDecimal(value.toString()));
                        if(value==null||(lower?comparison>0:comparison<0)){
                            schema.put(key,limit.value);
                            if(limit.exclusive)schema.put(exclusive,true);else schema.remove(exclusive);
                        }else if(comparison==0&&limit.exclusive)schema.put(exclusive,true);
                    }
                    break;
                case SIZE:case NON_EMPTY:
                    if(!size.isEmpty()){
                        String min="min"+size,max="max"+size;
                        int lower=limit.value==null?1:limit.value.intValueExact();
                        schema.merge(min,lower,(a,b)->Math.max((Integer)a,(Integer)b));
                        if(limit.maximum!=null)schema.merge(max,limit.maximum.intValueExact(),(a,b)->Math.min((Integer)a,(Integer)b));
                    }
                    break;
                case EMAIL:
                    if(type.equals("string"))schema.put("format","email");
                    break;
                case TRUE:case FALSE:
                    if(type.equals("boolean")){
                        List<Boolean> allowed=Collections.singletonList(limit.kind==WireShape.Limit.TRUE);
                        Object previous=schema.putIfAbsent("enum",allowed);
                        if(previous!=null&&!previous.equals(allowed)){schema.remove("enum");schema.put("x-jaa-validation-unresolved",true);}
                    }
                    break;
                default:break;
            }
        }
    }

    /** 호환 Row API와 표준 출력이 동일한 전송 선언에서 파라미터를 구성한다. */
    public static List<Map<String,Object>> parameters(List<FieldFact> fields){
        List<Map<String,Object>> parameters=new ArrayList<>();
        for(FieldFact field:fields){
            if(!field.direction.equals("REQ")||!Arrays.asList("query","path","header","cookie").contains(field.location))continue;
            Map<String,Object> value=object("name",field.path,"in",field.location,
                    "required",field.location.equals("path")||field.required.equals("Y"),"schema",project(field.wireShape));
            if(field.specShape!=null)value.put("x-jaa-local-spec-required",field.requiredBySpec);
            if(field.required.equals("U"))value.put("x-jaa-required-unresolved",true);
            if(!field.validations.isEmpty())value.put("x-jaa-validation-declarations",field.validations);
            if(!field.declaredDescription.isEmpty())value.put("description",field.declaredDescription);
            parameters.add(value);
        }
        return parameters;
    }
    /** 동일 Method·경로 충돌과 표준 표현 불가 경로는 누락 이유를 보존한다. */
    public static Map<String,Object> build(List<Row> rows){return build(rows,io.javaapplicationanalyzer.report.ReportLanguage.of("ko"));}
    public static Map<String,Object> build(List<Row> rows,io.javaapplicationanalyzer.report.ReportLanguage lang){
        Map<String,Object> paths=new TreeMap<>(),schemes=new TreeMap<>();
        List<Object> omitted=new ArrayList<>();
        Map<String,Integer> counts=new HashMap<>();
        Map<String,Set<String>> mainMethods=new HashMap<>(),equivalentPaths=new HashMap<>();
        for(Row row:rows)if(row.get("ROW_TYPE").equals("API")&&row.sourceScope==SourceFile.Scope.MAIN){
            mainMethods.computeIfAbsent(PATH.matcher(row.get("PATH")).replaceAll("{}"),key->new HashSet<>()).add(row.get("METHOD"));
            equivalentPaths.computeIfAbsent(PATH.matcher(row.get("PATH")).replaceAll("{}"),key->new HashSet<>()).add(row.get("PATH"));
        }
        Set<Row> testOverlaps=Collections.newSetFromMap(new IdentityHashMap<Row,Boolean>());
        for(Row row:rows)if(row.get("ROW_TYPE").equals("API")&&row.sourceScope==SourceFile.Scope.TEST){
            String path=row.get("PATH"),method=row.get("METHOD"),template=PATH.matcher(path).replaceAll("{}");
            Set<String> verbs=mainMethods.getOrDefault(template,Collections.emptySet());
            Set<String> mainPaths=equivalentPaths.get(template);
            if(!verbs.isEmpty()&&(verbs.contains(method)||verbs.contains("ANY")||method.equals("ANY")||!mainPaths.contains(path)))testOverlaps.add(row);
        }
        for(Row row:rows)if(row.get("ROW_TYPE").equals("API")&&!testOverlaps.contains(row)){
            String path=row.get("PATH");
            counts.merge(row.get("METHOD")+" "+path,1,Integer::sum);
            equivalentPaths.computeIfAbsent(PATH.matcher(path).replaceAll("{}"),key->new HashSet<>()).add(path);
        }
        for(Row r:rows){if(!r.get("ROW_TYPE").equals("API"))continue;String method=r.get("METHOD"),path=r.get("PATH"),id=r.get("API_ID");String invalid=null;
            if(testOverlaps.contains(r))invalid=lang.english()?"Test source overlaps a main source route":"업무 소스 경로와 겹치는 테스트 선언";
            else if(!METHODS.contains(method)||!path.startsWith("/")||PATH.matcher(path).replaceAll("").matches(".*[{}*?#].*"))invalid="지원되지 않는 경로/HTTP Method";
            else if(counts.get(method+" "+path)>1||counts.containsKey("ANY "+path))invalid="동일 Method·경로 또는 ANY 복수 선언";
            else if(equivalentPaths.getOrDefault(PATH.matcher(path).replaceAll("{}"),Collections.emptySet()).size()>1)invalid="동일 템플릿 경로의 서로 다른 변수명 선언";
            List<Object> params=new ArrayList<>(),specialHeaders=new ArrayList<>();Set<String> keys=new HashSet<>(),pathNames=new HashSet<>();Matcher matcher=PATH.matcher(path);while(matcher.find())pathNames.add(matcher.group(1));Set<String> declared=new HashSet<>();
            List<Map<String,Object>> parameters=parameters(r.fieldFacts);
            for(Map<String,Object> p:parameters.isEmpty()?r.specParameters:parameters){String name=(String)p.get("name"),where=(String)p.get("in");if(!keys.add(where+":"+(where.equals("header")?name.toLowerCase(Locale.ROOT):name))){invalid="중복 파라미터 선언";break;}if(where.equals("path")){if(!pathNames.contains(name)){invalid="경로와 파라미터 불일치";break;}declared.add(name);}if(where.equals("header")&&Arrays.asList("authorization","accept","content-type").contains(name.toLowerCase(Locale.ROOT))){specialHeaders.add(p);continue;}params.add(p);}
            if(!declared.containsAll(pathNames))invalid="경로 변수 선언 미해결";
            if(invalid!=null){omitted.add(object("apiId",id,"method",method,"path",path,"reason",lang.text(invalid),"sourceSet",r.sourceScope.name(),
                    "mappingConditions",io.javaapplicationanalyzer.model.RouteCondition.json(r.routeConditions),
                    "specSecurity",r.specSecurity==null?null:r.specSecurity.json()));continue;}
            Map<String,Object> op=object("operationId",id,"summary",r.get("NAME_KO"),"description",r.get("PURPOSE"),"parameters",params,"responses",object("default",object("description",lang.text("실제 응답 상태·직렬화 미확인"))),"x-jaa-status","PARTIAL","x-jaa-evidence",r.get("ENTRY_SOURCE"));
            if(r.sourceScope==SourceFile.Scope.TEST)op.put("x-jaa-source-set",r.sourceScope.name());
            if(!r.routeConditions.isEmpty())op.put("x-jaa-mapping-conditions",io.javaapplicationanalyzer.model.RouteCondition.json(r.routeConditions));
            if(r.specDeclarations.size()>1)op.put("x-jaa-local-spec-declarations",SpecOperationFact.json(r.specDeclarations));
            if(r.apiBoundary!=null)op.put("x-jaa-api-boundary",r.apiBoundary.json());
            SpecSecurity security=r.specSecurity;
            if(security!=null){
                op.put("x-jaa-local-spec-security",security.json());
                if(security.standardProjection()){
                    schemes.putAll(security.schemes);
                    op.put("security",security.alternatives);
                }
            }
            // Authorization, Accept, Content-Type은 일반 header parameter가 될 수 없다.
            // 전체 API를 누락시키거나 인증 스킴을 창작하지 않고 선언을 확장 속성에 보존한다.
            if(!specialHeaders.isEmpty())op.put("x-jaa-special-header-declarations",specialHeaders);
            if(r.specBody){
                op.put("x-jaa-request-body-declaration",r.get("REQ_BODY"));
                if(r.requestStructure!=null){
                    Map<String,Object> candidate=shape(r.requestStructure,bodyFields(r.fieldFacts,"REQ"),"");
                    op.put("x-jaa-json-structure-candidate",candidate);
                    // 명시 JSON 미디어와 해결된 합성 구조만 표준 requestBody로 제공한다.
                    if(r.jsonConsumes&&!r.bodyRequired.equals("U"))op.put("requestBody",object("required",r.bodyRequired.equals("Y"),"content",object("application/json",object("schema",candidate)),"x-jaa-confidence","PARTIAL"));
                }
            }
            if(r.requestPayload!=null&&!RequestPayload.JSON.equals(r.requestPayload.mediaType)){
                Map<String,Object> payloadSchema=r.requestPayload.schema();
                // 명시 매체와 해석 가능한 바인딩만 표준 객체에 제공한다.
                op.put("requestBody",object("required",r.requestPayload.parts.stream().anyMatch(p->p.required),"content",object(r.requestPayload.mediaType,object("schema",payloadSchema)),"x-jaa-confidence","PARTIAL"));
            }
            if(!r.get("RESPONSE").isEmpty())op.put("x-jaa-response-declaration",r.get("RESPONSE"));
            if(r.responseStructure!=null){
                Map<String,Object> candidate=shape(r.responseStructure,bodyFields(r.fieldFacts,"RES"),"");
                op.put("x-jaa-response-structure-candidate",candidate);
                // 실제 HTTP 코드는 미확인하므로 200/201을 임의 생성하지 않는다.
                if(r.jsonProduces&&(r.apiBoundary==null||r.apiBoundary.responseBody!=io.javaapplicationanalyzer.model.ApiBoundary.Body.NONE&&r.apiBoundary.responseBody!=io.javaapplicationanalyzer.model.ApiBoundary.Body.UNKNOWN))op.put("responses",object("default",object("description",lang.text("명시 JSON 반환 선언의 구조 후보; 실제 상태·직렬화 미확인"),"content",object("application/json",object("schema",candidate)),"x-jaa-confidence","PARTIAL")));
            }
            // 상태 후보는 실제 응답 본문이나 상태 확정을 가정하지 않고 표준 응답 키로만 보존한다.
            @SuppressWarnings("unchecked") Map<String,Object> responses=(Map<String,Object>)op.get("responses");
            for(Integer code:r.sourceStatuses)responses.put(code.toString(),object("description",lang.text("소스 상태 선언 후보; 실제 응답 및 해당 본문 미확인"),"x-jaa-confidence","INFERRED"));
            @SuppressWarnings("unchecked") Map<String,Object> verbs=(Map<String,Object>)paths.computeIfAbsent(path,k->new LinkedHashMap<String,Object>());verbs.put(method.toLowerCase(Locale.ROOT),op);
        }
        Map<String,Object> result=object("openapi","3.0.3","info",object("title",lang.text("JAA 소스 선언 분석"),"version",BuildInfo.version(),"description",lang.text("부분 분석: 실제 요청·응답 및 보안 설정 미확인. 운영 호출용 명세가 아님.")),"paths",paths,"x-jaa-omitted",omitted);
        if(!schemes.isEmpty())result.put("components",object("securitySchemes",schemes));
        return result;
    }
    private static Map<String,FieldFact> bodyFields(List<FieldFact> fields,String direction){
        Map<String,FieldFact> index=new HashMap<>();
        for(FieldFact field:fields)if(field.direction.equals(direction)&&field.location.equals("body"))index.putIfAbsent(field.path,field);
        return index;
    }

    /** 합성 구조의 필드에 원본 선언의 타입, 필수 여부와 검증 제약을 연결한다. */
    private static Map<String,Object> shape(Object value,Map<String,FieldFact> fields,String path){
        FieldFact field=fields.get(path);
        if(value instanceof Map){
            Map<String,Object> properties=new LinkedHashMap<>();
            List<String> required=new ArrayList<>();
            for(Map.Entry<?,?> entry:((Map<?,?>)value).entrySet()){
                String key=(String)entry.getKey(),child=path.isEmpty()?key:path+"."+key;
                properties.put(key,shape(entry.getValue(),fields,child));
                FieldFact declaration=fields.get(child);
                if(declaration!=null&&declaration.required.equals("Y"))required.add(key);
            }
            Map<String,Object> result=object("type","object","properties",properties);
            if(!required.isEmpty())result.put("required",required);
            if(field!=null)applyLimits(result,field.wireShape.constraints);
            return result;
        }
        if(value instanceof List){
            List<?> list=(List<?>)value;
            WireShape item=field==null?null:field.wireShape.element;
            Object schema=item!=null&&!item.kind.equals("object")?project(item):list.isEmpty()?object():shape(list.get(0),fields,path+"[]");
            Map<String,Object> result=object("type","array","items",schema);
            if(field!=null)applyLimits(result,field.wireShape.constraints);
            return result;
        }
        if(field!=null&&!field.wireShape.kind.isEmpty())return project(field.wireShape);
        if(value instanceof Boolean)return object("type","boolean");
        if(value instanceof Float||value instanceof Double||value instanceof BigDecimal)return object("type","number");
        if(value instanceof Number)return object("type","integer");
        return object("type","string");
    }
}
