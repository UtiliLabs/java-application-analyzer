package io.javaapplicationanalyzer.analysis;


import io.javaapplicationanalyzer.config.*;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.request.RequestPayload;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 로컬 OpenAPI/Swagger 선언과 Java 소스 선언을 비교한다. 원격 참조, 예제값, 서버 비밀은 읽어 출력하지 않는다. */
public final class SpecAnalyzer {
    private static final Set<String> METHODS=new HashSet<>(Arrays.asList("get","post","put","patch","delete","head","options","trace"));
    private final Settings settings;
    // 참조는 탐색 단계에서 이미 허용된 파일 집합 안에서만 해석한다. 경로를 직접 열지 않는다.
    private final Map<String,SourceFile> allowed=new HashMap<>();
    private final Map<String,Map<String,Object>> documents=new HashMap<>();
    private final IdentityHashMap<Map<String,Object>,String> owners=new IdentityHashMap<>();
    private final Set<String> attempted=new HashSet<>();
    private final Map<String,List<Operation>> specs=new TreeMap<>();
    private RequestCredentials.ValueIndex credentialValues=new RequestCredentials.ValueIndex();
    private long loadedBytes;
    public SpecAnalyzer(Settings settings){this.settings=Objects.requireNonNull(settings);}
    private static final class Field {final String direction,location,name,type,description; final boolean required; Field(String d,String l,String n,String t,String desc,boolean r){direction=d;location=l;name=n;type=t;description=desc;required=r;}String key(){return direction+"/"+location+"/"+(location.equals("header")?name.toLowerCase(Locale.ROOT):name);}String text(){return location+" / "+name+" : "+type+" / 필수 "+(required?"Y":"N")+(description.isEmpty()?"":" / "+description);}
        Field protect(RequestCredentials credentials){
            String safe=credentials.description(description);
            return safe.equals(description)?this:new Field(direction,location,name,type,safe,required);
        }
    }
    private static final class SchemaBudget {int steps;}
    /** 로컬 입력 제약과 그 출처를 보존한다. 샘플 후보는 따로 계산한다. */
    static final class InputContract {
        final SpecConstraints constraints;
        final String evidence;
        final boolean required;
        InputContract(SpecConstraints constraints,String evidence,boolean required){
            this.constraints=constraints;this.evidence=evidence;this.required=required;
        }
    }
    private enum RequestGap {
        REFERENCE("요청 명세 참조 미해결"),
        CONSTRAINT("요청 명세 제약 해석 미해결"),
        CONFLICT("요청 명세 제약에 공통 합성값 없음");

        final String reason;
        RequestGap(String reason){this.reason=reason;}
    }
    private final class Operation {
        SchemaBudget budget=new SchemaBudget();
        final String method,path,file;
        String name="",purpose="",category="";
        final List<String> categories=new ArrayList<>();

        void publishCategories(SemanticEntry row){
            for(int i=0;i<categories.size();i++){
                String safe=row.credentials.description(categories.get(i));
                if(safe.isEmpty())continue;
                String detail="업무 분류 / "+file+" / "+method+" "+path+" / tags["+i+"] / "+safe
                        +(i==0?" / 명세 선택":" / 후보");
                row.add("ENTRY_SOURCE",detail);
                if(!safe.equals(row.get("CATEGORY")))row.add("SPEC_DIFF",detail);
            }
        }
        SpecSecurity security;
        final Map<String,InputContract> inputs=new LinkedHashMap<>();
        final Map<String,Set<String>> requiredKeys=new LinkedHashMap<>();
        final Map<String,Set<String>> evaluatedKeys=new LinkedHashMap<>();
        final Map<String,Set<String>> closedKeys=new LinkedHashMap<>();
        final Set<String> requestMedia=new LinkedHashSet<>();
        boolean bodyRequired;

        /** required는 속성 정의 유무와 관계없이 해당 객체에 적용한다. */
        void objectKeys(String path,Map<String,Object> schema){
            if(schema.containsKey("properties")){
                Set<String> evaluated=evaluatedKeys.computeIfAbsent(path,k->new LinkedHashSet<>());
                for(String name:map(schema.get("properties")).keySet())if(identifier(name))evaluated.add(name);
            }
            if(!schema.containsKey("required"))return;
            Object raw=schema.get("required");
            if(!(raw instanceof List)||list(raw).size()>4096){
                note("요청 객체 필수 키 형식 또는 상한 미확인",true,RequestGap.CONSTRAINT);
                return;
            }
            Set<String> keys=requiredKeys.computeIfAbsent(path,k->new LinkedHashSet<>());
            for(Object key:list(raw)){
                String name=str(key);
                if(!identifier(name))note("요청 객체 필수 키 미해결",true,RequestGap.CONSTRAINT);
                else if(!Boolean.TRUE.equals(map(map(schema.get("properties")).get(name)).get("readOnly")))keys.add(name);
            }
        }

        /** 각 분기의 금지 조건은 교집합 밖에서도 보존한다. */
        void restrictKeys(String path,Set<String> keys){
            Set<String> previous=closedKeys.putIfAbsent(path,new LinkedHashSet<>(keys));
            if(previous!=null)previous.retainAll(keys);
        }

        /** 최종 합성값의 각 객체와 배열 항목을 검사한다. 비어 있는 배열에 항목 존재를 요구하지 않는다. */
        boolean acceptsBody(String path,Object value,int depth,int[] remaining){
            if(depth>16||--remaining[0]<0)return false;
            InputContract contract=inputs.get("body/"+(path.isEmpty()?"$":path));
            if(contract!=null&&(!contract.constraints.complete||!SpecConstraints.accepts(contract.constraints.shape,value)))return false;
            Set<String> keys=requiredKeys.get(path);
            if(keys!=null&&(!(value instanceof Map)||!map(value).keySet().containsAll(keys)))return false;
            Set<String> allowed=closedKeys.get(path);
            if(allowed!=null&&(!(value instanceof Map)||!allowed.containsAll(map(value).keySet())))return false;
            if(value instanceof Map){
                for(Map.Entry<String,Object> child:map(value).entrySet()){
                    String nested=path.isEmpty()?child.getKey():path+"."+child.getKey();
                    if(!acceptsBody(nested,child.getValue(),depth+1,remaining))return false;
                }
            }else if(value instanceof List){
                for(Object item:list(value))if(!acceptsBody(path+"[]",item,depth+1,remaining))return false;
            }
            return true;
        }
        final RequestCredentials credentials=new RequestCredentials(credentialValues);
        final List<Field> fields=new ArrayList<>();
        final Set<String> status=new TreeSet<>(),notes=new LinkedHashSet<>();
        final EnumSet<RequestGap> requestGaps=EnumSet.noneOf(RequestGap.class);
        Operation(String m,String p,String f){method=m;path=p;file=f;}
        void note(String reason,boolean request,RequestGap gap){
            notes.add(reason);
            if(request)requestGaps.add(gap);
        }
        SpecOperationFact fact(){
            List<SpecOperationFact.Field> declarations=new ArrayList<>();
            for(Field field:fields)declarations.add(new SpecOperationFact.Field(field.direction,field.location,field.name,field.type,field.required));
            return new SpecOperationFact(file,method,path,declarations,status,security==null?SpecSecurity.absent(file):security);
        }
    }
    /** 명시적 명세 파일만 읽고, 동일 Method·경로를 기준으로 소스와 비교한다. */
    void analyzeSemantic(Inventory inventory,SemanticResult result){
        ProjectStructure structure=new ProjectStructure(settings);structure.analyzeSemantic(inventory,result.diagnostics);analyzeSemantic(inventory,result,structure);
    }
    /** 다른 모듈의 동명 API 명세를 연결하지 않는다. 공유된 실제 프로젝트 인덱스를 재사용한다. */
    void analyzeSemantic(Inventory inventory,SemanticResult result,ProjectStructure structure){
        collect(inventory,result.diagnostics,structure);
        compareSources(result,structure);
    }
    /** 명세는 한 번만 읽는다. 인증 의미를 요청 생성 전에 공유한다. */
    void collect(Inventory inventory,List<Diagnostic> diagnostics,ProjectStructure structure) {
        credentialValues=new RequestCredentials.ValueIndex();
        allowed.clear();documents.clear();owners.clear();attempted.clear();loadedBytes=0;specs.clear();
        for (SourceFile file : inventory.files) {
            String name = file.relativePath.toLowerCase(Locale.ROOT);
            if (name.endsWith(".json") || name.endsWith(".yaml") || name.endsWith(".yml")) allowed.put(file.relativePath,file);
        }
        for (SourceFile file : inventory.files) {
            if (!allowed.containsKey(file.relativePath)) continue;
            String name = file.path().getFileName().toString().toLowerCase(Locale.ROOT);
            if (!(name.startsWith("openapi") || name.startsWith("swagger") || name.startsWith("api-docs"))) continue;
            RunCancellation.check();
            try {
                Map<String,Object> root=load(file.relativePath);
                if (!str(root.get("openapi")).matches("3\\.[0-9]+\\.[0-9]+(?:[-.A-Za-z0-9]*)?")
                        && !str(root.get("swagger")).equals("2.0")) {
                    note(diagnostics,file.relativePath,"OpenAPI/Swagger 버전 선언 미확인");
                    continue;
                }
                for (Operation op : operations(root,file.relativePath)) {
                    String key = scopedKey(structure.modulePath(op.file),file.scope,op.method,op.path);
                    specs.computeIfAbsent(key,k->new ArrayList<>()).add(op);
                }
            } catch(IOException invalid) {
                note(diagnostics,file.relativePath,"로컬 명세 구문·크기·지원 문법 제한");
            }
        }
    }
    RequestCredentials credentials(String module,SourceFile.Scope scope,String method,String path){
        RequestCredentials credentials=new RequestCredentials(credentialValues);
        for(String verb:method.equals("ANY")?Arrays.asList("GET","POST","PUT","PATCH","DELETE","HEAD","OPTIONS","TRACE"):Collections.singletonList(method))
            for(Operation operation:specs.getOrDefault(scopedKey(module,scope,verb,path),Collections.emptyList()))
                credentials.add(operation.credentials);
        return credentials;
    }
    /** 구조화된 매핑을 받은 호환 진입점에서도 명세로 확인한 인증 조건을 동일하게 보호한다. */
    private void mergeCredentials(SemanticEntry row){
        RequestCredentials credentials=credentials(row.sourceModule,row.sourceScope,row.get("METHOD"),row.get("PATH"));
        credentials.add(row.credentials);
        row.credentials=credentials;
        for(int i=0;i<row.routeConditions.size();i++){
            RouteCondition condition=row.routeConditions.get(i);
            String location=condition.kind.equals("params")?"query":condition.kind.equals("headers")?"header":"";
            if(location.isEmpty()||!condition.credentialInput.isEmpty())continue;
            String field=condition.value.replaceFirst("^!","").split("[=!]",2)[0];
            if(!credentials.protects(location,field))continue;
            int separator=condition.value.indexOf('=');
            if(separator>=0)credentials.remember(condition.value.substring(separator+1));
            row.routeConditions.set(i,new RouteCondition(condition.kind,"",condition.level,condition.evidence,field));
            if(row.syntheticRequest!=null)row.syntheticRequest=row.syntheticRequest.manual();
        }
        row.protectCredentialMetadata();
    }
    void protectPublishedMetadata(SemanticResult result){
        RequestCredentials shared=new RequestCredentials(credentialValues);
        for(SemanticEntry row:result.rows){
            row.credentials.shareProtectedValues(shared);
            row.protectCredentialMetadata();
        }
        result.diagnostics.replaceAll(diagnostic->{
            String reason=shared.mask(diagnostic.reason),action=shared.mask(diagnostic.action);
            return reason.equals(diagnostic.reason)&&action.equals(diagnostic.action)?diagnostic:
                    new Diagnostic(diagnostic.code,diagnostic.path,diagnostic.confidence,reason,action);
        });
    }
    Map<String,InputContract> inputs(String module,SourceFile.Scope scope,String method,String path){
        List<Operation> candidates=specs.getOrDefault(scopedKey(module,scope,method,path),Collections.emptyList());
        return candidates.isEmpty()||conflictingInputs(candidates)?Collections.emptyMap():candidates.get(0).inputs;
    }
    /** 게시 형식에 관계없이 실제 전송할 매체와 본문으로 요청 적격성을 결정한다. */
    boolean acceptsPayload(SemanticEntry row,Object body,RequestPayload payload){
        String key=scopedKey(row.sourceModule,row.sourceScope,row.get("METHOD"),row.get("PATH"));
        String media=payload!=null?payload.mediaType:body!=null?RequestPayload.JSON:"";
        boolean valid=true;
        for(Operation op:specs.getOrDefault(key,Collections.emptyList())){
            String reason=null;
            if(media.isEmpty()&&op.bodyRequired)reason="필수 명세 본문 누락";
            else if(!media.isEmpty()&&!op.requestMedia.isEmpty()&&!op.requestMedia.contains(media))
                reason="요청 Content-Type과 명세 매체 불일치";
            else if(body!=null&&!op.acceptsBody("",body,0,new int[]{16384}))
                reason="최종 합성 본문의 필수 키 또는 명세 제약 미충족";
            if(reason!=null){
                row.add("CALL_READY",reason+" / 실행 요청 미생성 / "+op.file);
                row.add("SPEC_DIFF",reason+" / "+op.file);
                valid=false;
            }
        }
        return valid;
    }

    boolean conflictingInputs(String module,SourceFile.Scope scope,String method,String path){
        return conflictingInputs(specs.getOrDefault(scopedKey(module,scope,method,path),Collections.emptyList()));
    }
    boolean applyRequestGaps(SemanticEntry row){
        List<Operation> candidates=new ArrayList<>(specs.getOrDefault(scopedKey(row.sourceModule,row.sourceScope,row.get("METHOD"),row.get("PATH")),Collections.emptyList()));
        if(!row.get("METHOD").equals("ANY"))candidates.addAll(specs.getOrDefault(scopedKey(row.sourceModule,row.sourceScope,"ANY",row.get("PATH")),Collections.emptyList()));
        boolean unresolved=false;
        for(Operation candidate:candidates)for(RequestGap gap:candidate.requestGaps){
            String detail=gap.reason+" / 실행 요청 미생성 / "+candidate.file;
            if(!row.items("CALL_READY").contains(detail))row.add("CALL_READY",detail);
            unresolved=true;
        }
        return unresolved;
    }
    private static boolean conflictingInputs(List<Operation> operations){
        if(operations.size()<2)return false;
        Map<String,InputContract> first=operations.get(0).inputs;
        for(Operation op:operations.subList(1,operations.size())){
            if(!op.inputs.keySet().equals(first.keySet()))return true;
            for(Map.Entry<String,InputContract> input:op.inputs.entrySet()){
                InputContract previous=first.get(input.getKey());
                if(previous.required!=input.getValue().required||!previous.constraints.same(input.getValue().constraints))return true;
            }
        }
        return false;
    }
    private void input(Map<String,Object> root,Operation op,String location,String name,Map<String,Object> schema,boolean required){
        boolean protectedInput=op.credentials.protects(location,name);
        if(protectedInput){
            op.credentials.remember(schema.get("default"));
            op.credentials.remember(schema.get("const"));
        }
        if(!protectedInput&&Collections.disjoint(schema.keySet(),Arrays.asList(
                "type","properties","minimum","exclusiveMinimum","maximum","exclusiveMaximum","minLength","maxLength","minItems","maxItems","items",
                "pattern","enum","const","allOf","propertyNames","unevaluatedProperties","unevaluatedItems",
                "minContains","maxContains","contentSchema","$dynamicRef","$recursiveRef","format","default","uniqueItems","multipleOf","oneOf","anyOf","not","additionalProperties","minProperties","maxProperties",
                "contains","prefixItems","dependentRequired","dependentSchemas","if","then","else","patternProperties")))return;
        boolean modern=str(root.get("openapi")).startsWith("3.1.");
        SpecConstraints constraints=SpecConstraints.read(schema,protectedInput,modern,raw->resolve(root,raw,op,new HashSet<>(),true),0);
        if(!constraints.complete&&!protectedInput)op.note("요청 제약의 지원 범위 또는 교집합 미확정 / "+location+"."+name,
                true,constraints.impossible?RequestGap.CONFLICT:RequestGap.CONSTRAINT);
        op.inputs.put(location+"/"+(location.equals("header")?name.toLowerCase(Locale.ROOT):name),new InputContract(constraints,op.file,required));
    }
    void compareSources(SemanticResult result,ProjectStructure structure){
        if(specs.isEmpty())return;
        Map<String,Integer> sourceCounts=new HashMap<>();
        for(SemanticEntry row:result.rows)if(row.kind==SemanticEntry.Kind.API)
            sourceCounts.merge(scopedKey(row.sourceModule,row.sourceScope,row.get("METHOD"),row.get("PATH")),1,Integer::sum);
        Set<String> found=new HashSet<>();
        for(SemanticEntry row:result.rows){
            if(row.kind!=SemanticEntry.Kind.API)continue;
            mergeCredentials(row);
            if(applyRequestGaps(row)&&row.syntheticRequest!=null)row.syntheticRequest=row.syntheticRequest.manual();
            String key=scopedKey(row.sourceModule,row.sourceScope,row.get("METHOD"),row.get("PATH"));
            List<Operation> candidates=specs.get(key);
            if(candidates==null){
                row.add("SPEC_DIFF","읽은 로컬 명세에서 동일 Method·경로 미발견; 명세 완전성 미확인");
                continue;
            }
            found.add(key);
            for(Operation candidate:candidates)row.specDeclarations.add(candidate.fact());
            if(candidates.size()==1&&sourceCounts.getOrDefault(key,0)==1){
                compare(row,candidates.get(0));
                linkSecurity(row,candidates.get(0).security,candidates.get(0).file);
            }else{
                row.add("SPEC_DIFF","동일 경로의 복수 소스/명세 선언: 자동 병합 금지");
                invalidateNegative(row,"REQ");
                invalidateNegative(row,"RES");
                List<SpecSecurity> declared=new ArrayList<>();
                for(Operation candidate:candidates){
                    SpecSecurity security=candidate.security==null?SpecSecurity.absent(candidate.file):candidate.security;
                    declared.add(security);
                    row.add("ACCESS_DETAIL","명세 인증 "+security.status()+" / "+candidate.file);
                    for(Field field:candidate.fields)row.add("SPEC_DIFF","별도 명세 필드 / "+field.direction+" / "+field.location+" / "+field.name+" : "+field.type+" / "+candidate.file);
                    row.evidenceFiles.add(candidate.file);
                }
                SpecSecurity security=SpecSecurity.reconcile(declared);
                linkSecurity(row,security,security.evidence);
                if(conflictingInputs(candidates)){
                    if(row.syntheticRequest!=null)row.syntheticRequest=row.syntheticRequest.manual();
                    row.add("CALL_READY","복수 명세 요청 제약 미확정 — 실행 요청 미생성");
                }
            }
            if(!row.items("SPEC_DIFF").isEmpty())row.add("CALL_READY","소스·명세 차이 확인 후 테스트");
        }
        for(Map.Entry<String,List<Operation>> e:specs.entrySet())if(!found.contains(e.getKey()))for(Operation op:e.getValue()){SemanticEntry row=new SemanticEntry(StableId.of("SPEC",op.file,op.method,op.path),"SPEC_ONLY","API 상세");row.sourceModule=structure.modulePath(op.file);row.sourceScope=allowed.get(op.file).scope;row.credentials=op.credentials;row.specDeclarations.add(op.fact());row.put("MODULE",structure.module(op.file));row.put("METHOD",op.method);row.put("PATH",op.path);row.put("NAME_KO",op.credentials.description(op.name));row.put("PURPOSE",op.credentials.description(op.purpose));row.put("CATEGORY",op.credentials.description(op.category));linkSecurity(row,op);row.evidence(op.file,op.file);row.put("ENTRY_SOURCE","로컬 명세 선언 / "+op.file);row.confidence(Confidence.PARTIAL, "명세 전용, 구현 미확인");row.put("SPEC_DIFF","동일 Method·경로의 소스 선언 미발견; 실제 구현 미확인");op.publishCategories(row);row.put("CALL_READY","명세 전용 — 실행 요청 미생성");row.put("MANUAL_YN","Y");for(String dir:Arrays.asList("REQ","RES"))for(String c:Arrays.asList("PI","CREDIT","SENSITIVE","UNIQUE","AUTH"))row.put(dir+"_"+c,"U");for(Field raw:op.fields){Field f=raw.protect(row.credentials);row.add(f.direction.equals("RES")?"RESPONSE":f.location.equals("body")?"REQ_BODY":"REQ_PARAMS","명세 전용 / "+f.text());classify(row,f,f.type,op);}for(String status:op.status)row.add("STATUS_ERRORS","명세 응답 "+status);for(String n:op.notes)row.add("DIAGNOSTICS",n);result.rows.add(row);}
        for(SemanticEntry row:result.rows)row.protectCredentialMetadata();
    }
    private static String scopedKey(String module,SourceFile.Scope scope,String method,String path){return StableId.of("SPEC_SCOPE",module,scope.name(),method,path);}
    /** 작업 단위 선언이 전역 기본값을 재정의한다. 배열 대안과 한 대안 내부의 AND를 보존한다. */
    private SpecSecurity security(Map<String,Object> root,Map<String,Object> operation,Operation context){
        boolean local=operation.containsKey("security");
        if(!local&&!root.containsKey("security"))return null;
        Object raw=(local?operation:root).get("security");
        Map<String,Object> definitions=map(map(root.get("components")).get("securitySchemes"));
        if(definitions.isEmpty())definitions=map(root.get("securityDefinitions"));
        Map<String,Object> schemes=new LinkedHashMap<>();
        List<Map<String,List<String>>> alternatives=new ArrayList<>();
        boolean resolved=raw instanceof List&&list(raw).size()<=32;
        if(resolved)for(Object alternative:list(raw)){
            if(!(alternative instanceof Map)||map(alternative).size()>16){resolved=false;continue;}
            Map<String,List<String>> selected=new LinkedHashMap<>();
            for(Map.Entry<String,Object> requirement:map(alternative).entrySet()){
                String name=requirement.getKey();
                if(!identifier(name)||!(requirement.getValue() instanceof List)){resolved=false;continue;}
                Map<String,Object> definition=resolve(root,definitions.get(name),context,new HashSet<>());
                String type=str(definition.get("type")),scheme=str(definition.get("scheme")).toLowerCase(Locale.ROOT);
                if(type.equals("basic")){type="http";scheme="basic";}
                Map<String,Object> candidate=new LinkedHashMap<>();
                candidate.put("x-jaa-declaration-name",name);
                candidate.put("type",type);
                if(type.equals("http")&&(scheme.equals("bearer")||scheme.equals("basic")))candidate.put("scheme",scheme);
                else if(type.equals("apiKey")&&Arrays.asList("header","cookie","query").contains(str(definition.get("in")))
                        &&identifier(str(definition.get("name")))){
                    candidate.put("in",str(definition.get("in")));
                    candidate.put("name",str(definition.get("name")));
                }else if(type.equals("oauth2")){
                    Map<String,Object> flows=map(definition.get("flows"));
                    Set<String> offered=new TreeSet<>();
                    Set<String> profiles=new TreeSet<>();
                    for(String flow:Arrays.asList("implicit","password","clientCredentials","authorizationCode"))if(flows.containsKey(flow)){
                        profiles.add(flow);
                        for(String scope:map(map(flows.get(flow)).get("scopes")).keySet())if(scopeIdentifier(scope))offered.add(scope);
                    }
                    if(profiles.isEmpty()){resolved=false;continue;}
                    candidate.put("x-jaa-authorization-flows",new ArrayList<>(profiles));
                    candidate.put("x-jaa-offered-scopes",new ArrayList<>(offered));
                    if(!offered.containsAll(list(requirement.getValue()))){resolved=false;continue;}
                }else if(!type.equals("openIdConnect")){resolved=false;continue;}
                List<String> scopes=new ArrayList<>();
                if(list(requirement.getValue()).size()>64){resolved=false;continue;}
                for(Object scope:list(requirement.getValue()))if((type.equals("oauth2")||type.equals("openIdConnect"))
                        &&scope instanceof String&&scopeIdentifier((String)scope))scopes.add((String)scope);
                if(scopes.size()!=list(requirement.getValue()).size()){resolved=false;continue;}
                String id=StableId.of("AUTH",context.file,name,type,scheme,str(definition.get("in")),str(definition.get("name")));
                schemes.put(id,candidate);
                selected.put(id,scopes);
            }
            if(selected.size()==map(alternative).size())alternatives.add(selected);
        }
        if(!resolved)context.notes.add("로컬 명세 인증 방식·참조 또는 제약 미해결");
        return new SpecSecurity(context.file,local?"OPERATION":"GLOBAL",resolved,schemes,alternatives);
    }
    private static boolean scopeIdentifier(String text){return text.matches("[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}")&&WireNamePolicy.safe(text);}

    private void linkSecurity(SemanticEntry row,Operation operation){linkSecurity(row,operation.security,operation.file);}
    private void linkSecurity(SemanticEntry row,SpecSecurity security,String file){
        if(security==null||security.status().equals("ABSENT")){
            row.specSecurity=security;
            if(!row.accessDeclaration.isEmpty())row.add("SPEC_DIFF","명세 인증 선언 없음 / 소스 "+row.accessDeclaration+" / "+file);
            return;
        }
        row.specSecurity=security;
        List<String> details=new ArrayList<>();
        for(Object raw:security.schemes.values()){
            Map<String,Object> scheme=map(raw);
            details.add(scheme.get("x-jaa-declaration-name")+": "+scheme.get("type")
                    +(scheme.containsKey("scheme")?" "+scheme.get("scheme"):scheme.containsKey("in")?" "+scheme.get("in")+"/"+scheme.get("name"):""));
        }
        row.add("ACCESS_DETAIL","로컬 명세 인증 "+security.status()+" / "+security.scope
                +(details.isEmpty()?"":" / "+String.join(", ",details))+" / "+security.evidence+" / 실제 적용 미확인");
        if(row.domain!=SemanticEntry.Domain.API)return;
        if(!security.resolved){
            if(row.syntheticRequest!=null)row.syntheticRequest=row.syntheticRequest.manual();
            row.add("CALL_READY","명세 인증 입력 위치 확인 후 테스트");
            if(security.scope.equals("MULTIPLE"))row.add("SPEC_DIFF","복수 명세 인증 계약 충돌 또는 미해결 — 실행 요청 미생성");
            return;
        }
        boolean sourcePublic=row.methodAccessEvidence.isEmpty()&&Arrays.asList("permitAll","anonymous").contains(row.accessDeclaration);
        boolean sourceProtected=row.accessDeclaration.startsWith("has")||Arrays.asList("authenticated","fullyAuthenticated","rememberMe")
                .contains(row.accessDeclaration)||!row.methodAccessEvidence.isEmpty();
        if(security.requiresAuthentication()&&!sourceProtected){
            row.add("SPEC_DIFF","명세 인증 요구 / "+security.evidence+" / 소스 "
                    +(row.accessDeclaration.isEmpty()?"대응 인증 선언 미확인":row.accessDeclaration+" / "+row.accessDeclarationEvidence));
            if(sourcePublic&&settings.enabled("API_AUTH_MISSING")){
                SemanticEntry review=SecurityRules.candidateEntry("API_AUTH_MISSING",row.accessDeclarationEvidence,
                        row.get("ENTRY_ID")+":spec-auth",row.accessDeclarationScope);
                review.add("REASONS","로컬 명세 인증 요구 / "+security.evidence+" / 소스 공개 규칙 "+row.accessDeclaration);
                SecurityRules.link(row,review);
            }
        }else if(sourceProtected&&!security.requiresAuthentication()){
            row.add("SPEC_DIFF","소스 "+row.accessDeclaration+" / "+row.accessDeclarationEvidence
                    +" / 명세 인증 "+security.status()+" / "+security.evidence);
        }
        if(!security.requiresAuthentication()||row.syntheticRequest==null)return;
        if(security.alternatives.size()!=1||security.alternatives.get(0).size()!=1){
            row.add("CALL_READY","명세 인증 조합의 테스트 환경 입력을 확인하세요.");
            row.syntheticRequest=row.syntheticRequest.manual();
            return;
        }
        String schemeId=security.alternatives.get(0).keySet().iterator().next();
        Map<String,Object> scheme=map(security.schemes.get(schemeId));
        String header="http".equals(scheme.get("type"))?"Authorization":
                "header".equals(scheme.get("in"))?str(scheme.get("name")):"";
        if(!header.matches("[A-Za-z0-9][A-Za-z0-9_-]{0,79}")||Arrays.asList("content-type","accept","cookie")
                .contains(header.toLowerCase(Locale.ROOT))){
            row.add("CALL_READY","명세 인증 입력 위치 확인 후 테스트");
            row.syntheticRequest=row.syntheticRequest.manual();
            return;
        }
        if(row.routeConditions.stream().anyMatch(condition->condition.kind.equals("headers")
                &&condition.input.equalsIgnoreCase(header)&&condition.match==RouteCondition.Match.ABSENT)){
            row.add("CALL_READY","명세 인증 헤더가 소스의 금지 조건과 충돌하여 실행 요청 보류");
            row.syntheticRequest=row.syntheticRequest.manual();
            return;
        }
        row.syntheticRequest=row.syntheticRequest.credentialHeader(header);
        row.add("CALL_HEADERS",header+" / 명세 인증용 변수 / 테스트 환경에서 직접 입력");
    }
    /** UTF-8 파일의 실제 읽기량을 제한하며 허용 목록 밖의 접근을 금지한다. */
    private Object read(SourceFile f)throws IOException{ByteArrayOutputStream b=new ByteArrayOutputStream();try(InputStream in=f.open()){byte[] a=new byte[8192];int n;while((n=in.read(a))!=-1){if(b.size()+n>settings.maxFileBytes||loadedBytes+n>32L*1024*1024)throw new IOException("size");loadedBytes+=n;b.write(a,0,n);}}byte[] raw=b.toByteArray();String text=StandardCharsets.UTF_8.newDecoder().decode(java.nio.ByteBuffer.wrap(raw)).toString();if(text.startsWith("\uFEFF"))text=text.substring(1);
        try {return text.trim().startsWith("{")?JsonReader.parseSpecification(text):Yaml.parseSpecification(raw).root();}
        catch(IllegalArgumentException | Yaml.YamlError invalid){throw new IOException("spec syntax",invalid);}
    }
    private List<Operation> operations(Map<String,Object> root,String file)throws IOException {
        List<Operation> result=new ArrayList<>();
        for(Map.Entry<String,Object> pathDeclaration:map(root.get("paths")).entrySet()){
            String path=pathDeclaration.getKey();
            if(result.size()>=10000)throw new IOException("spec operation limit");
            if(!safePath(path)){
                Operation hidden=new Operation("ANY","[보호 또는 미지원 경로: "+StableId.of("PATH",file,Integer.toString(result.size()))+"]",file);
                hidden.notes.add("명세 경로 형식 또는 비밀값 후보 — 원문 비출력, 실행 요청 미생성");
                result.add(hidden);
                continue;
            }
            Operation pathContext=new Operation("",path,file);
            Map<String,Object> pathItem=resolve(root,pathDeclaration.getValue(),pathContext,new HashSet<>(),true);
            for(Map.Entry<String,Object> method:pathItem.entrySet()){
                if(!METHODS.contains(method.getKey()))continue;
                if(result.size()>=10000)throw new IOException("spec operation limit");
                Operation op=new Operation(method.getKey().toUpperCase(Locale.ROOT),path,file);
                op.notes.addAll(pathContext.notes);
                op.requestGaps.addAll(pathContext.requestGaps);
                Map<String,Object> declaration=map(method.getValue());
                if (!(method.getValue() instanceof Map)) op.note("명세 작업 선언 미확인", true, RequestGap.CONSTRAINT);
                op.security=security(root,declaration,op);
                op.credentials.add(op.security);
                List<?> tags=list(declaration.get("tags"));
                parameters(root,pathItem,declaration,op);
                if (declaration.containsKey("requestBody")) {
                    Map<String,Object> request=resolve(root,declaration.get("requestBody"),op,new HashSet<>(),true);
                    if (!(request.get("content") instanceof Map) || map(request.get("content")).isEmpty()) {
                        op.note("요청 본문 매체 선언 미확인", true, RequestGap.CONSTRAINT);
                    } else content(root,request,op,"REQ",Boolean.TRUE.equals(request.get("required")));
                }
                for(Map.Entry<String,Object> response:map(declaration.get("responses")).entrySet()){
                    if(response.getKey().matches("[1-5][0-9]{2}|[1-5]XX|default"))op.status.add(response.getKey());
                    Map<String,Object> schema=resolve(root,response.getValue(),op,new HashSet<>());
                    if(schema.containsKey("schema"))schema(root,schema.get("schema"),op,"RES","",new HashSet<>(),0,false);
                    content(root,schema,op,"RES",false);
                }
                op.credentials.observeMetadata(str(declaration.get("summary")));
                op.credentials.observeMetadata(str(declaration.get("description")));
                for(Object tag:tags)op.credentials.observeMetadata(str(tag));
                op.name=op.credentials.description(str(declaration.get("summary")));
                op.purpose=op.credentials.description(str(declaration.get("description")));
                for(Object tag:tags)op.categories.add(op.credentials.description(str(tag)));
                if(!op.categories.isEmpty())op.category=op.categories.get(0);
                result.add(op);
            }
            if(pathItem.isEmpty()&&!pathContext.notes.isEmpty()){
                Operation unresolved=new Operation("ANY",path,file);
                unresolved.notes.addAll(pathContext.notes);
                unresolved.requestGaps.addAll(pathContext.requestGaps);
                unresolved.notes.add("경로 항목 참조 미해결 — 실제 HTTP Method 미확인");
                result.add(unresolved);
            }
        }
        return result;
    }

    private void parameters(Map<String,Object> root,Map<String,Object> pathItem,Map<String,Object> operation,Operation op){
        Map<String,Field> parameters=new LinkedHashMap<>();
        if (pathItem.containsKey("parameters") && !(pathItem.get("parameters") instanceof List)
                || operation.containsKey("parameters") && !(operation.get("parameters") instanceof List)) {
            op.note("명세 파라미터 목록 미확인", true, RequestGap.CONSTRAINT);
        }
        for(Object group:Arrays.asList(pathItem.get("parameters"),operation.get("parameters")))for(Object raw:list(group)){
            Map<String,Object> param=resolve(root,raw,op,new HashSet<>(),true);
            if (param.isEmpty()) {
                if (!(raw instanceof Map) || map(raw).isEmpty()) {
                    op.note("명세 파라미터 형태 미확인", true, RequestGap.CONSTRAINT);
                }
                continue;
            }
            String name=str(param.get("name")),where=str(param.get("in"));
            boolean required=where.equals("path")||Boolean.TRUE.equals(param.get("required"));
            if(param.containsKey("content")){
                // content는 단순 schema 파라미터와 직렬화 규약이 다르다.
                op.note("파라미터 content의 매체별 직렬화 미지원",true,RequestGap.CONSTRAINT);
                continue;
            }
            if(where.equals("body")){
                op.bodyRequired|=required;
                schema(root,param.get("schema"),op,"REQ","",new HashSet<>(),0,required);
                continue;
            }
            if(!identifier(name)||!Arrays.asList("query","path","header","cookie","formData").contains(where)){
                op.note("명세 파라미터 이름 또는 위치 미해결 — 원문 비출력",true,RequestGap.CONSTRAINT);
                continue;
            }
            Map<String,Object> shape=resolve(root,param.get("schema"),op,new HashSet<>(),true);
            if (shape.isEmpty() && param.containsKey("schema")) {
                op.note("파라미터 스키마 미확인", true, RequestGap.CONSTRAINT);
            }
            if(shape.isEmpty())shape=param;
            String type=type(shape);
            if(where.equals("formData")){
                List<?> media=list(operation.containsKey("consumes")?operation.get("consumes"):root.get("consumes"));
                if(media.size()!=1||!Arrays.asList("application/x-www-form-urlencoded","multipart/form-data").contains(media.get(0))){
                    op.note("Swagger formData 매체 미해결",true,RequestGap.CONSTRAINT);
                    continue;
                }
                where=media.get(0).equals("multipart/form-data")?"multipart":"form";
                if(type.equals("file"))type="string";
            }
            if("password".equals(shape.get("format")))op.credentials.add(where,name);
            if(op.credentials.protects(where,name))op.credentials.remember(param.get("default"));
            input(root,op,where,name,shape,required);
            Field field=new Field("REQ",where,name,type,op.credentials.protects(where,name)?"":op.credentials.description(str(param.get("description"))),required);
            parameters.put(field.key(),field);
        }
        op.fields.addAll(parameters.values());
    }
    /** 허용된 파일만 지연 로드하며 총 읽기량과 문서 개수를 제한한다. */
    private Map<String,Object> load(String path)throws IOException{
        Map<String,Object> existing=documents.get(path);if(existing!=null)return existing;
        SourceFile file=allowed.get(path);if(file==null||!attempted.add(path)||attempted.size()>64||file.bytes<0||file.bytes>32L*1024*1024-loadedBytes)throw new IOException("명세 참조 한도 또는 범위");
        Map<String,Object> doc=map(read(file));documents.put(path,doc);registerOwner(doc,path);return doc;
    }
    /** 중첩 참조가 원래 선언 문서 기준으로 해석되도록 객체의 소속을 보존한다. */
    private void registerOwner(Object node,String path){if(node instanceof Map){Map<String,Object> m=map(node);owners.put(m,path);for(Object child:m.values())registerOwner(child,path);}else if(node instanceof List)for(Object child:(List<?>)node)registerOwner(child,path);}
    /** 루트 내부의 단순 상대 경로만 허용한다. URI·절대 경로·인코딩 우회는 해석하지 않는다. */
    private String localPath(String owner,String ref){if(!ref.matches("[\\p{L}\\p{N}_ .()/\\-]+")||ref.startsWith("/"))return null;Path base=Paths.get(owner).getParent();Path p=(base==null?Paths.get(ref):base.resolve(ref)).normalize();if(p.isAbsolute()||p.startsWith(".."))return null;String path=p.toString().replace('\\','/');SourceFile file=allowed.get(path);return file!=null&&(file.scope==SourceFile.Scope.MAIN||allowed.get(owner).scope==SourceFile.Scope.TEST)?path:null;}
    /** 동일/로컬 문서 JSON Pointer. 원격·범위 이탈·순환은 진단하고 원문 URI를 노출하지 않는다. */
    private Map<String,Object> resolve(Map<String,Object> root,Object node,Operation op,Set<String> seen){
        return resolve(root,node,op,seen,false);
    }

    private Map<String,Object> resolve(Map<String,Object> root,Object node,Operation op,Set<String> seen,boolean request){
        Map<String,Object> resolved=map(node);
        while(resolved.containsKey("$ref")){
            if(resolved.size()>1)op.note("$ref와 함께 선언된 추가 제약 미해결",request,RequestGap.CONSTRAINT);
            String ref=str(resolved.get("$ref")),owner=owners.getOrDefault(resolved,owners.getOrDefault(root,op.file));
            int hash=ref.indexOf('#');
            String file=hash<0?ref:ref.substring(0,hash),fragment=hash<0?"":ref.substring(hash+1);
            String target=file.isEmpty()?owner:localPath(owner,file);
            if(ref.isEmpty()||target==null||!fragment.isEmpty()&&!fragment.startsWith("/")||fragment.contains("%")){
                op.note("외부/다른 파일 $ref 미해석 — 원격·범위 밖 또는 미지원 참조",request,RequestGap.REFERENCE);
                return Collections.emptyMap();
            }
            if(!seen.add(target+"#"+fragment)||seen.size()>32){
                op.note("순환/과도한 $ref 미해석",request,RequestGap.REFERENCE);
                return Collections.emptyMap();
            }
            try{
                Object selected=load(target);
                if(!fragment.isEmpty())for(String part:fragment.substring(1).split("/",-1))selected=pointer(selected,part);
                resolved=map(selected);
                if(resolved.isEmpty())op.note("로컬 $ref 대상 미해결",request,RequestGap.REFERENCE);
            }catch(IOException ex){
                op.note("로컬 $ref 구문·범위·입력 제한으로 미해결",request,RequestGap.REFERENCE);
                return Collections.emptyMap();
            }
        }
        return resolved;
    }
    /** JSON Pointer의 배열 인덱스 및 RFC 6901 이스케이프를 검증한다. */
    private static Object pointer(Object node,String token){
        if(token.matches(".*~(?:[^01]|$).*"))return null;
        String part=token.replace("~1","/").replace("~0","~");
        if(node instanceof List){if(!part.matches("0|[1-9][0-9]{0,8}"))return null;int i=Integer.parseInt(part);List<?> values=(List<?>)node;return i<values.size()?values.get(i):null;}
        return map(node).get(part);
    }
    /** 요청의 JSON/Form/Multipart 위치를 분리하여 명세 비교에 전달한다. */
    private void content(Map<String,Object> root,Map<String,Object> item,Operation op,String dir,boolean required){
        Map<String,Object> media=map(item.get("content"));if(media.size()>1)op.notes.add("복수 Content-Type 선언 — 매체별 실제 변환 미확인");
        if(dir.equals("REQ")){
            op.bodyRequired|=required;
            op.requestMedia.addAll(media.keySet());
        }
        for(Map.Entry<String,Object> e:media.entrySet()){
            if(!e.getKey().matches("application/(json|[^/]+\\+json|x-www-form-urlencoded)|multipart/form-data")){op.note("미지원 Content-Type 선언",dir.equals("REQ"),RequestGap.CONSTRAINT);continue;}
            String location=dir.equals("REQ")&&e.getKey().equals("application/x-www-form-urlencoded")?"form":dir.equals("REQ")&&e.getKey().equals("multipart/form-data")?"multipart":"body";
            schema(root,map(e.getValue()).get("schema"),op,dir,location,"",new HashSet<>(),0,required);
        }
    }
    /** 기존 JSON의 중첩 경로는 유지하고 Form/Multipart 배열은 선언 항목 자체로 비교한다. */
    private void schema(Map<String,Object> root,Object raw,Operation op,String dir,String path,Set<String> active,int depth,boolean required){schema(root,raw,op,dir,"body",path,active,depth,required);}
    private void schema(Map<String,Object> root,Object raw,Operation op,String dir,String location,String path,Set<String> active,int depth,boolean required){
        boolean request=dir.equals("REQ");
        if (!(raw instanceof Map) || map(raw).isEmpty()) {
            op.note("명세 스키마 형태 또는 타입 미확인", request, RequestGap.CONSTRAINT);
            return;
        }
        if(++op.budget.steps>16384||depth>16||op.fields.size()>4096){op.note("명세 필드/깊이 제한",request,RequestGap.CONSTRAINT);return;}
        Set<String> stack=new HashSet<>(active);Map<String,Object> m=resolve(root,raw,op,stack,request);if(m.isEmpty())return;
        if(m.containsKey("additionalProperties"))op.notes.add("가변 스키마 일부 미해석");
        if(dir.equals("REQ")&&Boolean.TRUE.equals(m.get("readOnly"))||dir.equals("RES")&&Boolean.TRUE.equals(m.get("writeOnly")))return;
        String field=path.isEmpty()?"$":path;
        if(request&&"password".equals(m.get("format")))op.credentials.add(location,field);
        boolean scalarIntersection=m.containsKey("allOf")&&!m.containsKey("properties")&&!"object".equals(m.get("type"))
                &&(Arrays.asList("integer","number","boolean","string").contains(m.get("type"))
                ||list(m.get("allOf")).stream().anyMatch(branch->Arrays.asList("integer","number","boolean","string").contains(map(branch).get("type"))));
        if(request){
            if(location.equals("body"))op.objectKeys(path,m);
            if(!m.containsKey("allOf")||scalarIntersection)input(root,op,location,field,m,required);
            else{
                // 객체 교집합의 바깥 검증 키워드도 단독 스키마와 동일한 지원 범위를 적용한다.
                Map<String,Object> outer=new LinkedHashMap<>(m);
                outer.remove("allOf");
                // unevaluatedProperties는 같은 교집합의 모든 분기에서 평가한 키를 사용한다.
                if(location.equals("body")&&outer.get("unevaluatedProperties") instanceof Boolean)
                    outer.remove("unevaluatedProperties");
                outer.putIfAbsent("type","object");
                if(!"object".equals(outer.get("type")))
                    op.note("allOf 객체와 외부 타입 충돌",true,RequestGap.CONFLICT);
                else if(!SpecConstraints.read(outer,false,str(root.get("openapi")).startsWith("3.1."),
                        rawSchema->resolve(root,rawSchema,op,new HashSet<>(),true),0).complete)
                    op.note("allOf 외부 객체 제약 미지원",true,RequestGap.CONSTRAINT);
            }
        }
        if(m.containsKey("oneOf")||m.containsKey("anyOf")){
            // 대안 스키마의 합집합은 필드 존재 후보이다. 모든 분기에 존재해야 필수로 표시한다.
            String keyword=m.containsKey("oneOf")?"oneOf":"anyOf";List<?> branches=list(m.get(keyword));
            if(branches.isEmpty()||branches.size()>32||m.containsKey("oneOf")&&m.containsKey("anyOf")){op.note("복합 스키마 분기 제한 또는 충돌",request,RequestGap.CONSTRAINT);return;}
            Map<String,Field> union=new LinkedHashMap<>();Map<String,Integer> mandatory=new HashMap<>();Set<String> conflict=new HashSet<>();
            for(Object branch:branches){Operation alternative=new Operation(op.method,op.path,op.file);alternative.budget=op.budget;alternative.credentials.add(op.credentials);schema(root,branch,alternative,dir,location,path,stack,depth+1,required);op.notes.addAll(alternative.notes);op.requestGaps.addAll(alternative.requestGaps);op.credentials.add(alternative.credentials);Set<String> counted=new HashSet<>();
                for(Field f:alternative.fields){Field old=union.get(f.key());if(old!=null&&!old.type.equals(f.type))conflict.add(f.key());else if(old==null)union.put(f.key(),f);else if(!old.description.equals(f.description))union.put(f.key(),new Field(f.direction,f.location,f.name,f.type,"",false));if(f.required&&counted.add(f.key()))mandatory.merge(f.key(),1,Integer::sum);}
            }
            for(Field f:union.values())if(!conflict.contains(f.key()))op.fields.add(new Field(f.direction,f.location,f.name,f.type,f.description,mandatory.getOrDefault(f.key(),0)==branches.size()));else op.notes.add("복합 스키마 필드 타입 충돌 / "+f.name);
            op.notes.add(keyword+" 대안별 필드 존재 후보 — 실제 선택 조건 및 추가 제약 미확인");return;
        }
        if(m.containsKey("allOf")&&!scalarIntersection){
            // 교집합 객체의 필드만 합친다. 다른 구조/상충 타입은 임의의 단일 스키마로 확정하지 않는다.
            List<?> branches=list(m.get("allOf"));if(branches.isEmpty()||branches.size()>32){op.note("allOf 분기 제한 또는 미해결",request,RequestGap.CONSTRAINT);return;}
            Operation combined=new Operation(op.method,op.path,op.file);combined.budget=op.budget;combined.credentials.add(op.credentials);
            for(Object branch:branches){Map<String,Object> shape=resolve(root,branch,combined,new HashSet<>(stack),request);if(shape.isEmpty()||!(shape.containsKey("properties")||shape.containsKey("allOf")||type(shape).equals("object"))){combined.note("allOf 비객체 분기 미해결",request,RequestGap.CONSTRAINT);continue;}schema(root,branch,combined,dir,location,path,stack,depth+1,required);}
            Map<String,Field> fields=new LinkedHashMap<>();Set<String> conflicts=new HashSet<>();
            for(Field f:combined.fields){Field prior=fields.get(f.key());if(prior!=null&&!prior.type.equals(f.type)){conflicts.add(f.key());combined.note("allOf 필드 타입 충돌 / "+f.name,request,RequestGap.CONFLICT);}else if(prior==null)fields.put(f.key(),f);else fields.put(f.key(),new Field(f.direction,f.location,f.name,f.type,prior.description.equals(f.description)?f.description:"",prior.required||f.required));}
            for(Field f:fields.values())if(!conflicts.contains(f.key()))op.fields.add(f);
            op.notes.addAll(combined.notes);
            op.requestGaps.addAll(combined.requestGaps);
            op.credentials.add(combined.credentials);
            if(request&&location.equals("body")){
                if(Boolean.FALSE.equals(m.get("unevaluatedProperties")))
                    op.restrictKeys(path,combined.evaluatedKeys.getOrDefault(path,Collections.emptySet()));
                combined.closedKeys.forEach(op::restrictKeys);
                combined.evaluatedKeys.forEach((key,keys)->op.evaluatedKeys.computeIfAbsent(key,k->new LinkedHashSet<>()).addAll(keys));
            }
            combined.requiredKeys.forEach((key,keys)->op.requiredKeys.computeIfAbsent(key,k->new LinkedHashSet<>()).addAll(keys));
            for(Map.Entry<String,InputContract> contract:combined.inputs.entrySet())
                if(op.inputs.putIfAbsent(contract.getKey(),contract.getValue())!=null)op.note("allOf 입력 제약 중복 / "+contract.getKey(),request,RequestGap.CONSTRAINT);
            // 바깥 스키마에 별도 제약이 있으면 그 교집합은 아직 미해결이다.
            if(m.containsKey("properties")||!location.equals("body")&&m.containsKey("required")||m.containsKey("items"))op.note("allOf 외부 추가 제약 미해결",request,RequestGap.CONSTRAINT);return;
        }
        Map<String,Object> props=map(m.get("properties"));if(!props.isEmpty()){
            List<?> req=list(m.get("required"));for(Map.Entry<String,Object> p:props.entrySet())if(identifier(p.getKey()))schema(root,p.getValue(),op,dir,location,path.isEmpty()?p.getKey():path+"."+p.getKey(),stack,depth+1,req.contains(p.getKey()));else op.note("스키마 필드 이름 보호 처리 또는 미지원",request,RequestGap.CONSTRAINT);return;
        }
        if(m.containsKey("items")&&location.equals("body")){schema(root,m.get("items"),op,dir,location,path+"[]",stack,depth+1,required);return;}
        String kind=type(m);
        InputContract contract=op.inputs.get(location+"/"+field);
        if(request&&kind.equals("미확인")&&contract!=null&&contract.constraints.complete)kind=contract.constraints.shape.kind;
        if(kind.equals("미확인"))op.note("스키마 타입 미해결",request,RequestGap.CONSTRAINT);
        op.fields.add(new Field(dir,location,field,kind,op.credentials.protects(location,field)?"":op.credentials.description(str(m.get("description"))),required));
    }
    /** 구조가 알려진 소스 필드와만 분류를 교차 확인하고 명세 전용 필드는 차이로 보존한다. */
    private void compare(SemanticEntry row,Operation op){
        String name=row.credentials.description(op.name),purpose=row.credentials.description(op.purpose),category=row.credentials.description(op.category);
        row.evidenceFiles.add(op.file);row.add("ENTRY_SOURCE","명세 / "+op.file);if(!name.isEmpty()){if(!row.get("NAME_KO").equals(name)&&!row.get("NAME_KO").isEmpty())row.add("SPEC_DIFF","한글명/설명: 소스 "+row.get("NAME_KO")+" / 명세 "+name);row.put("NAME_KO",name);}if(!purpose.isEmpty()){if(!row.get("PURPOSE").equals(purpose)&&!row.get("PURPOSE").isEmpty())row.add("SPEC_DIFF","용도: 소스 "+row.get("PURPOSE")+" / 명세 "+purpose);row.put("PURPOSE",purpose);}if(!category.isEmpty()){String sourceCategory=row.get("CATEGORY");if(!sourceCategory.isEmpty()&&!sourceCategory.equals(category))row.add("SPEC_DIFF","업무 분류: 소스 "+sourceCategory+" / 명세 "+category+" / "+op.file);row.put("CATEGORY",category);}op.publishCategories(row);for(String status:op.status)row.add("STATUS_ERRORS","명세 응답 "+status+" / 소스 실제 응답 미확인");for(Integer code:row.sourceStatuses)if(!op.status.contains(code.toString())&&!op.status.contains((code/100)+"XX")&&!op.status.contains("default"))row.add("SPEC_DIFF","소스 상태 후보 "+code+"가 명세에 없음 / 실제 응답 미확인");Map<String,String> source=new LinkedHashMap<>();Map<String,Boolean> required=new HashMap<>();for(Map<String,Object> p:row.specParameters){String key="REQ/"+str(p.get("in"))+"/"+(str(p.get("in")).equals("header")?str(p.get("name")).toLowerCase(Locale.ROOT):str(p.get("name")));source.put(key,type(map(p.get("schema"))));required.put(key,Boolean.TRUE.equals(p.get("required")));}// 실제 선언을 비교한다. 제약 때문에 샘플을 생성하지 못해도 필드는 사라지지 않는다.
        for(JavaSourceAnalyzer.FieldFact fact:row.fieldFacts){if(fact.path.isEmpty()&&!fact.location.equals("body")||fact.wireType.equals("미확인")||!Arrays.asList("body","query","path","header","cookie").contains(fact.location))continue;String key=fact.location.equals("header")?fact.specKey().toLowerCase(Locale.ROOT).replaceFirst("^req/","REQ/").replaceFirst("^res/","RES/"):fact.path.isEmpty()?fact.direction+"/"+fact.location+"/$":fact.specKey();source.put(key,fact.wireType);if(!fact.required.equals("U"))required.put(key,fact.required.equals("Y"));}
        // 배열 원소 등 구조화된 필드가 아직 없는 선언은 합성 구조를 후보로 보완한다.
        Map<String,String> sampleShape=new LinkedHashMap<>();flatten(sampleShape,"REQ/body/","",row.requestStructure);// 명세 비교는 선언 구조를 유지하되 본문이 없는 응답을 실제 전송으로 분류하지 않는다.
        flatten(sampleShape,"RES/body/","",row.responseStructure);
        boolean responseCandidate=row.apiBoundary!=null&&(row.apiBoundary.responseBody==ApiBoundary.Body.NONE
                ||row.apiBoundary.responseBody==ApiBoundary.Body.UNKNOWN);
        for(Map.Entry<String,String> e:sampleShape.entrySet())source.putIfAbsent(e.getKey(),e.getValue());Set<String> seen=new HashSet<>();for(Field raw:op.fields){Field f=raw.protect(row.credentials);String key=f.key();seen.add(key);String actual=source.get(key);if(actual==null){row.add("SPEC_DIFF","명세 필드: "+f.direction+" / "+f.text()+" / 소스 대응 미확인");invalidateNegative(row,f.direction);continue;}if(!actual.equals(f.type)){row.add("SPEC_DIFF","타입 차이: "+key+" / 소스 "+actual+" / 명세 "+f.type);invalidateNegative(row,f.direction);continue;}if(required.containsKey(key)&&required.get(key)!=f.required)row.add("SPEC_DIFF","필수 여부 차이: "+key+" / 소스 "+required.get(key)+" / 명세 "+f.required);if(!f.description.isEmpty()){compareDescription(row,f,op);row.add(f.direction.equals("RES")?"RESPONSE":f.location.equals("body")?"REQ_BODY":"REQ_PARAMS","명세 대응 설명 / "+f.text()+" / "+op.file);if(!responseCandidate||!f.direction.equals("RES"))classify(row,f,actual,op);}}for(String key:source.keySet())if(!seen.contains(key))row.add("SPEC_DIFF","소스 선언 필드 명세 대응 미확인: "+key);for(String n:op.notes)row.add("DIAGNOSTICS",n);if(!op.notes.isEmpty()){invalidateNegative(row,"REQ");invalidateNegative(row,"RES");}}
    /** 명세 불일치 또는 미해결이 있으면 충분히 분석되었다는 음성 판정을 유지하지 않는다. */
    private static void invalidateNegative(SemanticEntry row,String direction){
        // 명세의 차이는 실제 전송 본문이 없다고 확인한 경로를 변경하지 않는다.
        if(direction.equals("RES")&&row.apiBoundary!=null&&row.apiBoundary.responseBody==ApiBoundary.Body.NONE)return;
        for(String kind:Arrays.asList("PI","CREDIT","SENSITIVE","UNIQUE","AUTH"))if(row.get(direction+"_"+kind).equals("N"))row.put(direction+"_"+kind,"U");}
    private static void compareDescription(SemanticEntry row,Field field,Operation operation){
        boolean excludesCredit=PrivacyClassifier.excludesCredit(field.description);
        Set<String> changed=new HashSet<>();
        Set<String> kinds=new HashSet<>();
        for(int i=0;i<row.fieldFacts.size();i++){
            JavaSourceAnalyzer.FieldFact source=row.fieldFacts.get(i);
            if(!source.direction.equals(field.direction)||!source.location.equals(field.location))continue;
            String name=source.path.isEmpty()?"$":source.path;
            if(!(field.location.equals("header")?field.name.equalsIgnoreCase(name):field.name.equals(name)))continue;
            if(!source.declaredDescription.isEmpty()&&!source.declaredDescription.equals(field.description))
                row.add("SPEC_DIFF","필드 설명 차이 "+field.key()+" / 소스 "+source.declaredDescription
                        +" / "+source.evidence+" / 명세 "+field.description+" / "+operation.file);
            if(!excludesCredit)continue;
            List<PrivacyClassifier.Match> resolved=PrivacyClassifier.conflictingCredit(source.privacy);
            if(resolved==source.privacy)continue;
            row.fieldFacts.set(i,source.withPrivacy(row,resolved));
            changed.add("["+source.id+"] ");
            for(PrivacyClassifier.Match match:resolved)if(match.rule.equals("CREDIT-MEANING-CONFLICT"))kinds.add(match.kind);
        }
        if(changed.isEmpty())return;
        List<String> reasons=new ArrayList<>(row.items("CLASS_REASON"));
        row.remove("CLASS_REASON");
        for(String reason:reasons)if(changed.stream().noneMatch(reason::startsWith))row.add("CLASS_REASON",reason);
        for(String kind:kinds){
            boolean positive=row.fieldFacts.stream().filter(source->source.direction.equals(field.direction))
                    .flatMap(source->source.privacy.stream()).anyMatch(match->match.kind.equals(kind)&&match.status.equals("Y"));
            if(!positive)row.put(field.direction+"_"+kind,"U");
        }
        row.add("CLASS_REASON",field.direction+" "+field.name+" / CREDIT-MEANING-CONFLICT / 판단 U / 명세 "+operation.file);
    }
    /** 명세 타입을 Java 분류 규칙의 스칼라 타입으로 변환한다. */
    private void classify(SemanticEntry row,Field f,String actual,Operation op){
        String java=actual.equals("string")?"String":actual.equals("integer")?"long":actual.equals("number")?"double":actual.equals("boolean")?"boolean":actual;
        Set<String> unresolved=new HashSet<>();
        for(JavaSourceAnalyzer.FieldFact field:row.fieldFacts){
            if(!field.direction.equals(f.direction)||!field.location.equals(f.location))continue;
            if(!(f.location.equals("header")?field.path.equalsIgnoreCase(f.name):field.path.equals(f.name)))continue;
            for(PrivacyClassifier.Match match:field.privacy)if(match.status.equals("U"))unresolved.add(match.kind);
        }
        for(PrivacyClassifier.Match match:PrivacyClassifier.classify(f.name,f.name,java,f.description,op.path,settings)){
            boolean conflict=unresolved.contains(match.kind);
            String status=conflict?"U":match.status;
            if(status.equals("Y"))row.put(f.direction+"_"+match.kind,"Y");
            else if(!row.get(f.direction+"_"+match.kind).equals("Y"))row.put(f.direction+"_"+match.kind,"U");
            row.add("CLASS_REASON",f.direction+" "+f.name+" / "+match.kind+" / "+match.rule+" / 판단 "+status
                    +(conflict?" / 소스 분류 불확실성 유지":"")+" / 명세 "+op.file);
        }
    }
    private static void flatten(Map<String,String> dest,String prefix,String path,Object value){if(value instanceof Map){for(Map.Entry<?,?> e:((Map<?,?>)value).entrySet())flatten(dest,prefix,path.isEmpty()?e.getKey().toString():path+"."+e.getKey(),e.getValue());}else if(value instanceof List){List<?> l=(List<?>)value;if(!l.isEmpty())flatten(dest,prefix,path+"[]",l.get(0));}else if(value!=null)dest.put(prefix+(path.isEmpty()?"$":path),value instanceof Boolean?"boolean":value instanceof Float||value instanceof Double||value instanceof java.math.BigDecimal?"number":value instanceof Number?"integer":"string");}
    private static String type(Map<String,Object> shape){String t=str(shape.get("type"));return Arrays.asList("string","integer","number","boolean","object","array","file").contains(t)?t:"미확인";}
    private static boolean identifier(String s){return s.matches("[\\p{L}\\p{N}_.$-]{1,100}")&&WireNamePolicy.safe(s);}
    private static boolean safePath(String s){return s.matches("/[\\p{L}0-9_./{}:-]{0,300}")&&RouteSafety.safe(s,301);}
    private static String str(Object o){return o instanceof String?(String)o:"";}
    private static List<?> list(Object o){return o instanceof List?(List<?>)o:Collections.emptyList();}
    @SuppressWarnings("unchecked") private static Map<String,Object> map(Object o){return o instanceof Map?(Map<String,Object>)o:Collections.emptyMap();}
    private static void note(List<Diagnostic> diagnostics,String file,String reason){diagnostics.add(new Diagnostic("SPEC_PARTIAL",file,Confidence.PARTIAL,reason,"로컬 명세 원본 및 지원 범위 확인"));}

    public void analyze(Inventory inventory,JavaSourceAnalyzer.Result result){
        ProjectStructure structure=new ProjectStructure(settings);structure.analyzeSemantic(inventory,result.diagnostics);analyze(inventory,result,structure);
    }
    public void analyze(Inventory inventory,JavaSourceAnalyzer.Result result,ProjectStructure structure){
        LegacyRowBridge bridge=new LegacyRowBridge();SemanticResult semantic=result.semantic(bridge);
        Set<String> managed=new HashSet<>();
        for(JavaSourceAnalyzer.Row row:result.rows)if(row.syntheticRequest()!=null){
            managed.add(row.syntheticRequest().id);
            bridge.importRow(row).syntheticRequest=row.syntheticRequest();
        }
        analyzeSemantic(inventory,semantic,structure);
        // 호환 진입점에 이미 합성된 값은 요청 제약을 적용하기 전의 값이다.
        for(SemanticEntry row:semantic.rows)if(row.syntheticRequest!=null&&row.syntheticRequest.eligible){
            List<Operation> operations=specs.getOrDefault(scopedKey(row.sourceModule,row.sourceScope,row.get("METHOD"),row.get("PATH")),Collections.emptyList());
            boolean requiresValidation=operations.stream().flatMap(op->op.inputs.values().stream()).anyMatch(input->input.constraints.requiresSynthesis());
            if(requiresValidation){
                row.syntheticRequest=row.syntheticRequest.manual();
                row.add("CALL_READY","명세 요청 제약의 사후 대조 / 합성값 재평가 필요");
            }
        }
        List<JavaSourceAnalyzer.Row> rows=bridge.exportRows(semantic.rows);
        result.requests.removeIf(request->managed.contains(request.id));
        result.requests.addAll(bridge.requests());
        result.rows.clear();result.rows.addAll(rows);result.diagnostics.clear();result.diagnostics.addAll(semantic.diagnostics);
    }
}
