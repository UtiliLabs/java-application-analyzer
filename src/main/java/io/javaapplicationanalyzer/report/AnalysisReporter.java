package io.javaapplicationanalyzer.report;

import io.javaapplicationanalyzer.BuildInfo;
import io.javaapplicationanalyzer.analysis.*;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.analysis.JavaSourceAnalyzer.Row;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.request.PostmanSamples;
import io.javaapplicationanalyzer.request.OpenApiSamples;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import static io.javaapplicationanalyzer.report.Json.object;

/** 공통 분석 레코드에서 실제 XLSX·JSON·Postman 결과를 생성한다. 미지원 영역은 부분 분석으로 표시한다. */
public final class AnalysisReporter {
    /** 실제 출력된 파일과 상태를 기록하고 전체 결과를 동일한 분석 모델에서 생성한다. */
    public void write(Path dir,AnalysisResult inventory,JavaSourceAnalyzer.Result javaResult)throws IOException {write(dir,inventory,javaResult,new OutputPlan(null,null));}
    /** 지정한 결과물만 작성하되 분석 진단과 manifest는 항상 보존한다. */
    public void write(Path dir,AnalysisResult inventory,JavaSourceAnalyzer.Result javaResult,OutputPlan plan)throws IOException {write(dir,inventory,javaResult,plan,Settings.defaults());}
    /** 분석 시 적용한 설정을 보고서에 기록한다. */
    public AnalysisOutcome write(Path dir,AnalysisResult inventory,JavaSourceAnalyzer.Result javaResult,OutputPlan plan,Settings settings)throws IOException {
        return write(dir,AnalysisSnapshot.prepare(inventory,javaResult,settings,java.time.LocalDate.now(java.time.ZoneOffset.UTC)),plan,settings);
    }
    /** Exporters preserve the analysis outcome; publication failures affect only the run outcome. */
    public AnalysisOutcome write(Path dir,AnalysisSnapshot prepared,OutputPlan plan,Settings settings)throws IOException {
        return write(dir,prepared,plan,settings,PrivateOutput.permissionNotice(dir));
    }
    /** 기존 게시 경로의 권한 진단은 분석 범위와 독립적으로 출력한다. */
    public AnalysisOutcome write(Path dir,AnalysisSnapshot prepared,OutputPlan plan,Settings settings,String permissionNotice)throws IOException {
        return write(dir,prepared,plan,settings,permissionNotice,null);
    }
    public AnalysisOutcome write(OutputDirectory.Transaction transaction,AnalysisSnapshot prepared,OutputPlan plan,Settings settings,String permissionNotice)throws IOException {
        return write(transaction.stage(),prepared,plan,settings,permissionNotice,transaction);
    }
    private AnalysisOutcome write(Path dir,AnalysisSnapshot prepared,OutputPlan plan,Settings settings,String permissionNotice,OutputDirectory.Transaction transaction)throws IOException {
        if(!prepared.settingsSha256.equals(settings.fingerprint()))throw new IllegalArgumentException("Snapshot settings mismatch");
        OutputBatch batch=new OutputBatch(dir,transaction);
        List<Row> all=prepared.projectRows();List<Diagnostic> ds=new ArrayList<>(prepared.diagnostics);
        Row project=all.stream().filter(row->row.get("ENTRY_ID").equals("PROJECT")).findFirst()
                .orElseThrow(() -> new IllegalStateException("Missing project report record"));
        if(!permissionNotice.isEmpty())ds.add(new Diagnostic("JAA_OUTPUT_PERMISSIONS","",Confidence.CONFIRMED,
                permissionNotice,"공유가 제한된 출력 디렉터리와 파일시스템을 사용하세요."));
        AnalysisOutcome analysisOutcome=prepared.outcome;
        boolean policyFailed=prepared.policyFailed;Map<String,Object> policySummary=prepared.policySummary;
        Map<String,PostmanSamples.Request> requestsById=new HashMap<>();
        for(PostmanSamples.Request request:prepared.requests)requestsById.put(request.id,request);
        Map<String,RequestStatus> requestStatuses=new LinkedHashMap<>();
        Map<String,Row> apiById=new HashMap<>();
        ReportLanguage lang=ReportLanguage.of(settings.reportLanguage);
        for(Row row:all){
            String kind=row.get("ROW_TYPE");
            if(row.sourceScope==SourceFile.Scope.TEST)row.add("CONTEXT",lang.english()?"Test source":"테스트 소스");
            if(kind.equals("API"))apiById.put(row.get("API_ID"),row);
            if(kind.equals("API")||kind.equals("SPEC_ONLY")){
                RequestStatus status=requestStatus(row,requestsById.get(row.get("API_ID")));
                requestStatuses.put(row.get("ENTRY_ID"),status);
                row.add("CALL_READY",status.label);
            }
        }
        Map<String,Object> requestCounts=object("generated",count(requestStatuses,RequestStatus.GENERATED),
                "partial",count(requestStatuses,RequestStatus.PARTIAL),"unavailable",count(requestStatuses,RequestStatus.UNAVAILABLE),
                "specOnly",count(requestStatuses,RequestStatus.SPEC_ONLY));
        Map<String,Object> analysisCoverage=new LinkedHashMap<>(prepared.coverage);
        analysisCoverage.put("sourceSets",sourceSets(prepared,all,requestStatuses,settings.includeTests));
        ImpactIndex.Result impact=prepared.impact;String notice=lang.notice(prepared.notice);
        boolean xlsx = plan.formats.contains("xlsx");
        boolean html = plan.formats.contains("html");
        List<String[]> master = xlsx || html ? schema("report-master-columns.tsv", 5) : Collections.emptyList();
        Map<String,List<String[]>> detailSchema=xlsx||plan.formats.contains("json")?detailSchema():Collections.emptyMap();
        Map<String,List<DetailProjection.Detail>> detailed=new LinkedHashMap<>();
        for(Map.Entry<String,List<String[]>> sheet:detailSchema.entrySet()){List<DetailProjection.Detail> entries=new ArrayList<>();for(Row row:all)entries.addAll(DetailProjection.project(row,sheet.getKey(),sheet.getValue()));detailed.put(sheet.getKey(),entries);}
        Map<String,Object> physicalSheets=xlsx?writeBooks(batch,all,plan,master,detailSchema,detailed,notice,lang):Collections.emptyMap();
        if(plan.formats.contains("openapi")){batch.write("openapi.json",w->json(w.resolve("openapi.json"),OpenApiSamples.build(all,lang)));}
        if(html){batch.write("index.html",w->HtmlReport.write(w.resolve("index.html"),all,master,notice,lang));}
        if(plan.formats.contains("json")){
        List<Object> data=new ArrayList<>();for(Row r:all){Map<String,Object> contributions=new LinkedHashMap<>();for(String key:r.cells.keySet())contributions.put(key,r.items(key));Map<String,Object> record=object("sheet",r.sheet,"fields",new LinkedHashMap<>(r.cells),"items",contributions,"facts",semanticFacts(r),"sourceSet",r.sourceScope.name());if(requestStatuses.containsKey(r.get("ENTRY_ID")))record.put("requestStatus",requestStatuses.get(r.get("ENTRY_ID")).name());if(lang.english()){Map<String,String> display=new LinkedHashMap<>();for(String key:r.cells.keySet())display.put(key,lang.row(r,key));record.put("displayFields",display);record.put("sheetDisplay",lang.text(r.sheet));}data.add(record);}
        List<Object> detailData=new ArrayList<>();for(List<DetailProjection.Detail> list:detailed.values())for(DetailProjection.Detail detail:list){Map<String,Object> record=detail.json();if(lang.english()){record.put("displayCells",lang.details(detail));record.put("sheetDisplay",lang.text(detail.sheet));}detailData.add(record);}
        Map<String,Object> resultJson=object("schemaVersion",BuildInfo.REPORT_SCHEMA,"analyzerVersion",BuildInfo.version(),"developmentRevision",BuildInfo.REVISION,"ruleCatalogVersion",BuildInfo.REVISION,"effectiveSettingsSha256",settings.fingerprint(),"settingsSources",settings.sources,"status",analysisOutcome.status,"requestCounts",requestCounts,"symbols",symbols(prepared.symbols),"records",data,"detailRecords",detailData,"relations",impact.relations,"reverseImpact",impact.reverse);List<Object> coverage=new ArrayList<>();for(BodyCoverageFact f:prepared.bodyCoverage)coverage.add(object("symbolId",f.symbolId,"evidence",f.evidence,"body",f.body.name(),"declaration",f.declaration.name()));resultJson.put("javaBodyCoverage",coverage);resultJson.put("analysisCoverage",analysisCoverage);resultJson.put("ruleCatalog",SecurityRules.descriptions(settings,lang::text));resultJson.put("diagnosticsFile","diagnostics.json");resultJson.put("ruleCatalogDetails",SecurityRules.details(settings,lang::text));batch.write("analysis-result.json",w->json(w.resolve("analysis-result.json"),resultJson));
        }
        if(plan.formats.contains("postman")||plan.formats.contains("xlsx")||plan.formats.contains("html")||plan.formats.contains("json"))for(PostmanSamples.Request request:prepared.requests)if(request.payload!=null)for(Map.Entry<String,String> file:request.payload.files(request.id).entrySet()){batch.write(file.getKey(),w->PrivateOutput.text(w.resolve(file.getKey()),file.getValue()));}
        if(plan.formats.contains("postman")){
            PostmanSamples.Result pm=PostmanSamples.build(prepared.requests,lang,
                    request->folders(apiById.get(request.id),lang),
                    request->{Row row=apiById.get(request.id);return row==null?request.method:ReportLabels.route(row);},
                    request->{Row row=apiById.get(request.id);return row==null?"":row.get("MODULE");});
            batch.write("postman_collection.json",w->json(w.resolve("postman_collection.json"),pm.collection));
            batch.write("postman_environment.json",w->json(w.resolve("postman_environment.json"),pm.environment));
        }
        // 미해결 요청은 파일 및 Excel의 호출 준비 상태에서 보존한다.
        List<Object> omitted=new ArrayList<>();
        for (Row r : all) if (Arrays.asList("API","SPEC_ONLY").contains(r.get("ROW_TYPE")) && r.get("POSTMAN_ID").isEmpty()) {
            RequestStatus requestStatus = requestStatuses.get(r.get("ENTRY_ID"));
            if (requestStatus == null) throw new IllegalStateException("Missing request generation status");
            omitted.add(object("apiId",r.get("API_ID"),"entryId",r.get("ENTRY_ID"),"sourceSet",r.sourceScope.name(),
                    "rowType",r.get("ROW_TYPE"),"requestStatus",requestStatus.name(),"reason",lang.row(r,"CALL_READY")));
        }
        if(plan.formats.contains("postman")){batch.write("postman-unresolved.json",w->json(w.resolve("postman-unresolved.json"),omitted));}
        List<Object> diagnostics=new ArrayList<>();for(Diagnostic d:ds)diagnostics.add(object("code",d.code,"path",d.path,"confidence",d.confidence.name(),"reason",lang.text(d.reason),"action",lang.text(d.action)));batch.write("diagnostics.json",w->json(w.resolve("diagnostics.json"),diagnostics));
        batch.write("analysis.log",w->PrivateOutput.text(w.resolve("analysis.log"),String.join(System.lineSeparator(),Arrays.asList(
                notice,lang.row(project,"COVERAGE"),lang.text("API 선언 수: ")+all.stream().filter(r->r.get("ROW_TYPE").equals("API")).count(),
                "outputFailures="+batch.failed.size(),""))));
        if(batch.written.isEmpty())throw new IOException("No output could be written");
        AnalysisOutcome outcome=batch.failed.isEmpty()?analysisOutcome:AnalysisOutcome.PARTIAL;
        List<Object> outputs=new ArrayList<>();
        try(DirectoryStream<Path> stream=Files.newDirectoryStream(dir)){for(Path f:stream)if(!batch.written.containsKey(f.getFileName().toString()))throw new IOException("미등록 출력 파일");}
        for(Map.Entry<String,String> file:batch.written.entrySet())outputs.add(object("name",file.getKey(),"status",analysisOutcome==AnalysisOutcome.PARTIAL?"WRITTEN_PARTIAL":"WRITTEN","sha256",file.getValue()));
        for(String name:batch.failed)outputs.add(object("name",name,"status","FAILED","errorCode","JAA_EXPORT_IO"));
        json(dir.resolve("manifest.json"),object("schemaVersion",BuildInfo.REPORT_SCHEMA,"analyzerVersion",BuildInfo.version(),"developmentRevision",BuildInfo.REVISION,"ruleCatalogVersion",BuildInfo.REVISION,"effectiveSettingsSha256",settings.fingerprint(),"settingsSources",settings.sources,"effectiveSettings",settings.effectivePublicSettings(),"status",outcome.status,"analysisStatus",analysisOutcome.status,"exitCode",outcome.exitCode,"apiCount",all.stream().filter(r->r.get("ROW_TYPE").equals("API")).count(),"requestCount",prepared.requests.size(),"requestCounts",requestCounts,"diagnosticCount",ds.size(),"policyFailed",policyFailed,"policyThreshold",settings.failOn,"policySummary",policySummary,"analysisCoverage",analysisCoverage,"reportLanguage",settings.reportLanguage,"formats",plan.formats,"reports",plan.reports,"physicalSheets",physicalSheets,"outputs",outputs));
        return outcome;
    }
    private enum RequestStatus {
        GENERATED("요청 샘플 생성"),PARTIAL("일부 요청 정보 추가 확인 필요"),
        UNAVAILABLE("요청 샘플 생성 불가"),SPEC_ONLY("명세 전용 API");
        final String label;
        RequestStatus(String label){this.label=label;}
    }

    private static RequestStatus requestStatus(Row row,PostmanSamples.Request request){
        if(row.get("ROW_TYPE").equals("SPEC_ONLY"))return RequestStatus.SPEC_ONLY;
        if(request!=null)return request.headerVariables.isEmpty()&&request.url.unresolved.stream().allMatch("baseUrl"::equals)
                ?RequestStatus.GENERATED:RequestStatus.PARTIAL;
        return row.get("CALL_URL").isEmpty()&&row.get("CALL_BODY").isEmpty()?RequestStatus.UNAVAILABLE:RequestStatus.PARTIAL;
    }

    private static long count(Map<String,RequestStatus> requests,RequestStatus status){
        return requests.values().stream().filter(candidate->candidate==status).count();
    }

    /** 선언과 보안 근거를 원본 소스 범위에 붙여 집계한다. 연계된 동일 이슈의 중복 노출은 한 건으로 계산한다. */
    private static Map<String,Object> sourceSets(AnalysisSnapshot snapshot,List<Row> rows,Map<String,RequestStatus> requests,boolean includeTests) {
        Map<String,Object> summary=new LinkedHashMap<>();
        Map<String,SourceFile.Scope> symbols=new HashMap<>();
        for(SymbolFact symbol:snapshot.symbols)symbols.put(symbol.id,SourceFile.Scope.forPath(symbol.file));
        for(SourceFile.Scope scope:SourceFile.Scope.values()){
            Map<String,Long> ruleCounts=new TreeMap<>();
            Map<RequestStatus,Long> requestCounts=new EnumMap<>(RequestStatus.class);
            Set<String> findings=new HashSet<>();
            long apiCount=0,confirmedCount=0;
            for(Row row:rows){
                if(row.sourceScope==scope){
                    if(row.get("ROW_TYPE").equals("API"))apiCount++;
                    RequestStatus request=requests.get(row.get("ENTRY_ID"));
                    if(request!=null)requestCounts.merge(request,1L,Long::sum);
                }
                for(Row record:SecurityRules.findings(row).values()){
                    if(record.sourceScope!=scope||!findings.add(record.finding.id))continue;
                    ruleCounts.merge(record.finding.rule,1L,Long::sum);
                    if(record.finding.confirmed)confirmedCount++;
                }
            }
            long bodies=0,unresolved=0;
            for(BodyCoverageFact fact:snapshot.bodyCoverage)if(symbols.get(fact.symbolId)==scope){
                bodies++;
                if(fact.body==BodyCoverageFact.State.UNRESOLVED||fact.declaration==BodyCoverageFact.State.UNRESOLVED)unresolved++;
            }
            summary.put(scope.name(),object("included",scope==SourceFile.Scope.MAIN||includeTests,
                    "javaFiles",snapshot.javaFilesByScope.getOrDefault(scope,0L),"declarations",symbols.values().stream().filter(s->s==scope).count(),
                    "bodyDeclarations",bodies,"unresolvedBodyOrDeclaration",unresolved,"apiCount",apiCount,
                    "requestCounts",object("generated",requestCounts.getOrDefault(RequestStatus.GENERATED,0L),
                        "partial",requestCounts.getOrDefault(RequestStatus.PARTIAL,0L),
                        "unavailable",requestCounts.getOrDefault(RequestStatus.UNAVAILABLE,0L),
                        "specOnly",requestCounts.getOrDefault(RequestStatus.SPEC_ONLY,0L)),
                    "confirmedFindings",confirmedCount,"suspectedFindings",findings.size()-confirmedCount,"findingsByRule",ruleCounts));
        }
        return summary;
    }

    private static List<String> folders(Row row,ReportLanguage lang){
        if(row==null)return Collections.emptyList();
        String category=row.get("CATEGORY");
        List<String> path=new ArrayList<>();
        if(row.sourceScope==SourceFile.Scope.TEST)path.add(lang.english()?"Test sources":"테스트 소스");
        path.add(ReportLabels.module(row,lang));
        path.add(category.isEmpty()?lang.text("미확인"):category);
        return path;
    }

    /** 기존 86열 계약과 별도로 실제 타입화된 원천/SQL/필드 근거를 JSON에 보존한다. 표시 문자열을 재파싱하지 않는다. */
    private static Map<String,Object> semanticFacts(Row row){
        List<Object> fields=new ArrayList<>(),flows=new ArrayList<>(),bindings=new ArrayList<>(),mapper=new ArrayList<>();
        for(JavaSourceAnalyzer.FieldFact f:row.fieldFacts){
            List<Object> classes=new ArrayList<>();for(PrivacyClassifier.Match m:f.privacy)classes.add(object("kind",m.kind,"status",m.status,"rule",m.rule));
            Map<String,Object> field=object("id",f.id,"direction",f.direction,"location",f.location,"path",f.path,
                    "sourceName",f.sourceName,"type",f.type,"wireType",f.wireType,"required",f.required,"description",f.description,
                    "validations",f.validations,"privacy",classes,"evidence",f.evidence);
            if(!f.declaredDescription.isEmpty())field.put("declaredDescription",f.declaredDescription);
            if(f.specShape!=null)field.put("localSpec",object("evidence",f.specEvidence,"required",f.requiredBySpec,
                    "schema",OpenApiSamples.project(f.specShape),"sourceSchema",OpenApiSamples.project(f.sourceShape),
                    "effectiveSchema",OpenApiSamples.project(f.wireShape)));
            if(f.wireShape.defaultDeclared){
                field.put("defaultStatus",f.wireShape.defaultValue==null?"UNRESOLVED":"DECLARED");
                if(f.wireShape.defaultValue!=null)field.put("defaultValue",f.wireShape.defaultValue);
            }
            fields.add(field);
        }
        for(JavaSourceAnalyzer.FlowFact f:row.flowFacts)flows.add(object("id",f.id,"source",f.source,"destination",f.destination,"type",f.type,"protection",f.protection,"condition",f.condition,"evidence",f.evidence,"depth",f.depth,"confidence","INFERRED"));
        for(JavaSourceAnalyzer.SqlBinding b:row.sqlBindings)bindings.add(object("column",b.column,"parameter",b.parameter,"role",b.role,"condition",b.condition));
        for(JavaSourceAnalyzer.MapperInput m:row.mapperInputs)mapper.add(object("namespace",m.namespace,"methodKey",m.methodKey,"sourceModule",m.sourceModule,"parameter",m.parameter,"fieldId",m.fieldId,"path",m.path,"type",m.type,"protection",m.protection,"classification",m.classification,"condition",m.condition,"evidence",m.evidence));
        List<Object> jdbc=new ArrayList<>();for(JdbcArgumentFact j:row.jdbcArguments)jdbc.add(object("sqlId",j.sqlId,"position",j.position,"argumentCount",j.argumentCount,"fieldId",j.fieldId,"path",j.path,"type",j.type,"protection",j.protection,"condition",j.condition,"evidence",j.evidence,"depth",j.depth));
        List<Object> sqlCalls=new ArrayList<>();
        for(SqlCallFact call:row.sqlCalls.values())sqlCalls.add(object("id",call.id,"sqlId",call.sqlId,"phase",call.phase.name(),
                "evidence",call.evidence,"condition",call.condition,"position",call.position));
        List<Object> dispatch=new ArrayList<>();for(JavaSourceAnalyzer.DispatchFact d:row.dispatchFacts)dispatch.add(object("id",d.id,"caller",d.caller,"declared",d.declared,"implementation",d.implementation,"evidence",d.evidence,"beanDeclaration",d.beanDeclaration,"confidence","INFERRED"));
        List<Object> findings=new ArrayList<>(),policies=new ArrayList<>();
        for(Row record:SecurityRules.findings(row).values()){FindingFact f=record.finding;findings.add(object("id",f.id,"rule",f.rule,"severity",f.severity,"confirmed",f.confirmed,"evidence",f.evidence,"sqlId",f.sqlId,"sourceScope",object("file",f.scope.file,"className",f.scope.className,"methodSignature",f.scope.methodSignature,"sourceSet",record.sourceScope.name())));}
        for(SecurityRules.PolicyDecision d:row.policyDecisions)policies.add(object("findingId",d.findingId,"scopeId",d.scopeId,"severity",d.severity,"confirmed",d.confirmed,"active",d.active,"expired",d.expired,"conflict",d.conflict,"matchedExceptionIds",d.matched));
        List<Object> calls=new ArrayList<>();for(CallFact c:row.callFacts)calls.add(object("id",c.id,"callerId",c.callerId,"calleeId",c.calleeId,"caller",c.caller,"callee",c.callee,"evidence",c.evidence,"confidence",c.confidence.name()));
        List<Object> sqlShapes=new ArrayList<>();
        for(SqlFact fact:row.sqlFacts)sqlShapes.add(sqlShape(row.get("ENTRY_ID"),fact));
        for(Row related:row.relatedSql.values())for(SqlFact fact:related.sqlFacts)sqlShapes.add(sqlShape(related.get("ENTRY_ID"),fact));
        List<Object> ruleEvaluations=new ArrayList<>();for(RuleEvaluationFact f:row.ruleEvaluations){List<String> states=new ArrayList<>();for(RuleEvaluationFact.Outcome state:f.outcomes)states.add(state.name());ruleEvaluations.add(object("ruleId",f.ruleId,"coverage",f.coverage.name(),"outcomes",states,"findingIds",f.findingIds,"observationIds",f.observationIds,"applicability",f.applicability.name(),"execution",f.execution.name(),"locked",f.locked,"expectedSites",f.expectedSites,"knownSites",f.knownSites,"evaluatedSites",f.evaluatedSites,"unresolvedSites",f.unresolvedSites,"disabledSites",f.disabledSites,"siteIds",f.siteIds));}
        List<Object> ruleObservations=new ArrayList<>();for(RuleObservationFact fact:row.ruleObservations.values())ruleObservations.add(object("id",fact.id,"ruleId",fact.ruleId,"symbolId",fact.symbolId,"evidence",fact.evidence,"outcome",fact.outcome.name(),"runtimeVerified",false));
        List<Object> ruleSites=new ArrayList<>();for(RuleSiteFact fact:row.ruleSites.values())ruleSites.add(object("id",fact.id,"ruleId",fact.ruleId,"symbolId",fact.symbolId,"evidence",fact.evidence,"state",fact.state.name()));
        Map<String,Object> facts=object("ruleEvaluations",ruleEvaluations,"ruleObservations",ruleObservations,"ruleSites",ruleSites,"sqlShapes",sqlShapes,"fields",fields,"flows",flows,"sqlBindings",bindings,"mapperInputs",mapper,"jdbcArguments",jdbc,"dispatchCandidates",dispatch,"callEdges",calls,"findings",findings,"policyDecisions",policies,
                "sqlCalls",sqlCalls,"mappingConditions",RouteCondition.json(row.routeConditions));
        if(row.specSecurity!=null)facts.put("specSecurity",row.specSecurity.json());
        if(!row.specDeclarations.isEmpty())facts.put("localSpecDeclarations",SpecOperationFact.json(row.specDeclarations));
        return facts;
    }
    private static List<Object> symbols(List<SymbolFact> symbols){List<Object> result=new ArrayList<>();for(SymbolFact s:symbols)result.add(object("id",s.id,"ownerId",s.ownerId,"kind",s.kind.name(),"module",s.module,"file",s.file,"sourceSet",SourceFile.Scope.forPath(s.file).name(),"name",s.name,"signature",s.signature,"declaredType",s.declaredType,"evidence",s.evidence,"confidence",s.confidence.name(),"parentTypes",s.parentTypes));return result;}
    /** SQL 선언의 역할·바인딩·조건을 표시 문자열 재해석 없이 직렬화한다. */
    private static Map<String,Object> sqlShape(String id,SqlFact fact){
        List<Object> tables=new ArrayList<>(),columns=new ArrayList<>();
        for(SqlFact.TableUse t:fact.tables)tables.add(object("table",t.table,"crud",t.crud.name()));
        for(SqlFact.ColumnUse c:fact.columns)columns.add(object("column",c.column,"role",c.role.name(),"sourceKind",c.sourceKind.name(),"source",c.source,"condition",c.condition,"position",c.position));
        Map<String,Object> result=object("sqlId",id,"language",fact.language.name(),"operation",fact.operation.name(),"where",fact.where,"confidence",fact.confidence.name(),"condition",fact.condition,"safeStatement",fact.safeStatement,"tables",tables,"columns",columns,"diagnostics",fact.diagnostics);
        if(fact.positionalCount>=0)result.put("positionalCount",fact.positionalCount);
        if(!fact.dataSources.isEmpty()){
            List<Object> scopes=new ArrayList<>();
            for(SqlFact.DataSource source:fact.dataSources)
                scopes.add(object("id",source.id,"name",source.name,"evidence",source.evidence,"configuredDefault",source.configuredDefault,"confidence","INFERRED"));
            result.put("dataSources",scopes);
        }
        return result;
    }
    /** 고정 컬럼 계약은 공개 가능한 런타임 스키마 자원에서 읽는다. 비공개 정본은 포함하지 않는다. */
    private static List<String[]> schema(String name, int columns)throws IOException {
        List<String[]> rows = new ArrayList<>();
        InputStream input = AnalysisReporter.class.getResourceAsStream("/jaa/" + name);
        if (input == null) throw new IllegalStateException("Missing report schema");
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(input,StandardCharsets.UTF_8))) {
            reader.readLine();
            String line;
            while ((line = reader.readLine()) != null) {
                String[] fields = line.split("\t",-1);
                if (fields.length != columns) throw new IllegalStateException("Invalid report schema column count");
                rows.add(fields);
            }
        }
        if (rows.isEmpty()) throw new IllegalStateException("Empty report schema");
        return rows;
    }
    /** 정본의 시트별 대응 스키마를 순서대로 로드한다. */
    private static Map<String,List<String[]>> detailSchema()throws IOException{Map<String,List<String[]>> out=new LinkedHashMap<>();for(String[] row:schema("report-detail-mapping.tsv",4))out.computeIfAbsent(row[0],k->new ArrayList<>()).add(row);return out;}
    /** 하나의 모델에서 통합 보고서와 다섯 상세 시트를 출력한다. */
    private static Map<String,Object> writeBooks(OutputBatch batch,List<Row> rows,OutputPlan plan,List<String[]> master,Map<String,List<String[]>> sheets,Map<String,List<DetailProjection.Detail>> detailed,String notice,ReportLanguage lang)throws IOException{
        Set<String> allowed=new HashSet<>();for(String[] s:master)allowed.add(s[2]);for(Row r:rows)for(String key:r.cells.keySet())if(!allowed.contains(key))throw new IllegalStateException("Unknown report key");
        Set<String> visible=new HashSet<>(Arrays.asList("NAME_KO","METHOD","PATH","CATEGORY","PRIORITY","MAX_SEVERITY",
                "FINDING_COUNT","SUSPECT_COUNT","CONFIDENCE","MANUAL_YN","OWNER","REVIEW_STATUS","REVIEW_NOTE"));
        List<XlsxWriter.Column> cols=new ArrayList<>();List<String> keys=new ArrayList<>();
        for(String[] column:master){
            String key=column[2];
            if(key.equals("PART"))continue;
            keys.add(key);
            cols.add(new XlsxWriter.Column(lang.text(column[3]),key.equals("PATH")?routeWidth(rows):width(key),visible.contains(key)?0:1));
        }
        List<List<Object>> values=new ArrayList<>();for(Row r:rows){List<Object> v=new ArrayList<>();for(String key:keys){String val=lang.row(r,key);if(key.equals("API_ID")&&val.isEmpty())val=lang.text("해당 없음");if(key.endsWith("_COUNT")&&val.matches("[0-9]+"))v.add(Integer.parseInt(val));else v.add(val);}values.add(v);}
        XlsxWriter writer=new XlsxWriter();Map<String,Object> parts=new LinkedHashMap<>();if(plan.reports.contains("api"))writeBook(batch,writer,"01-API-Analysis.xlsx",Collections.singletonList(new XlsxWriter.Sheet(lang.text("API 통합 현황"),lang.text("JAA | API 통합 분석"),notice,cols,values,4,lang,true)),parts);
        List<XlsxWriter.Sheet> out=new ArrayList<>();
        for(Map.Entry<String,List<String[]>> e:sheets.entrySet()){
            if(!plan.sheet(e.getKey()))continue;
            List<XlsxWriter.Column> dc=new ArrayList<>();for(String[] def:e.getValue())dc.add(new XlsxWriter.Column(lang.text(def[2]),def[1].equals("1")?20:Math.max(26,width(def[3])),0));
            List<List<Object>> dv=new ArrayList<>();for(DetailProjection.Detail detail:detailed.get(e.getKey()))dv.add(lang.details(detail));
            out.add(new XlsxWriter.Sheet(lang.text(e.getKey()),lang.text("JAA | "+e.getKey()),notice,dc,dv,2,lang));
        }
        writeBook(batch,writer,"02-Analysis-Details.xlsx",out,parts);return parts;
    }
    private static void writeBook(OutputBatch batch,XlsxWriter writer,String name,List<XlsxWriter.Sheet> sheets,Map<String,Object> parts)throws IOException{
        Map<String,List<String>> produced=new LinkedHashMap<>();
        if(batch.write(name,w->produced.putAll(writer.writeParts(w.resolve(name),sheets))))parts.putAll(produced);
    }
    /** 식별자·판단·장문 컬럼을 구분하여 읽기 좋은 너비를 부여한다. */
    private static int width(String key){if(key.equals("API_ID")||key.equals("ENTRY_ID"))return 76;if(key.equals("METHOD")||key.endsWith("_YNU")||key.matches("(REQ|RES)_(PI|CREDIT|SENSITIVE|UNIQUE|AUTH)"))return 18;if(key.equals("ROW_TYPE"))return 20;if(key.equals("NAME_KO"))return 26;if(key.equals("PATH"))return 36;if(key.endsWith("_COUNT"))return 18;if(key.matches("CURL|SQL|FIXES|REASONS|DIAGNOSTICS|CALL_BODY|RESPONSE"))return 85;return 55;}
    private static int routeWidth(List<Row> rows){
        int width=width("PATH");
        for(Row row:rows){
            String path=row.get("PATH");
            while(width<100&&CellLayout.count(path,XlsxWriter.textWidth(width))>1)width=Math.min(100,width+4);
        }
        return width;
    }
    /** 산출물 파일의 실제 SHA-256을 스트리밍으로 계산한다. */
    static String hash(Path p)throws IOException{try{java.security.MessageDigest md=java.security.MessageDigest.getInstance("SHA-256");try(InputStream in=Files.newInputStream(p,LinkOption.NOFOLLOW_LINKS)){byte[] b=new byte[8192];int n;while((n=in.read(b))!=-1){RunCancellation.check();md.update(b,0,n);}}StringBuilder hex=new StringBuilder();for(byte b:md.digest())hex.append(String.format(Locale.ROOT,"%02x",b&255));return hex.toString();}catch(java.security.NoSuchAlgorithmException e){throw new IllegalStateException(e);}}
    /** UTF-8 JSON을 새 파일에만 기록한다. */
    private static void json(Path file,Object data)throws IOException{try(Writer w=PrivateOutput.writer(file)){Json.write(w,data);w.write('\n');}}
}
