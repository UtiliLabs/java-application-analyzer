package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import java.util.*;

/** 분석 단계의 조립 순서를 CLI와 출력 형식으로부터 분리한다. 원본을 변경하지 않고 결과만 반환한다. */
public final class AnalysisPipeline {
    private AnalysisPipeline(){}
    /** 진행 메시지는 관찰자에게만 전달하며 분석 결과와 독립적이다. */
    @FunctionalInterface
    public interface Observer {
        void complete(String stage,String count);
        default void start(String stage) {}
        /** 파싱이 끝났거나 입력 제한이 확인된 Java 파일의 실제 누적 건수. */
        default void javaFiles(int parsed,int failed,int total) {}
    }
    /** 탐색/선언 결과와 Java·SQL·명세를 연결한 분석 결과를 한 실행 단위로 전달한다. */
    public static final class Result {
        public final AnalysisResult declarations;
        public final JavaSourceAnalyzer.Result analysis;
        public final AnalysisSnapshot snapshot;
        private Result(AnalysisResult declarations,JavaSourceAnalyzer.Result analysis,AnalysisSnapshot snapshot){this.declarations=declarations;this.analysis=analysis;this.snapshot=snapshot;}
    }
    public static Result analyze(Inventory inventory,Settings settings){return analyze(inventory,settings,(stage,count)->{});}
    public static Result analyze(Inventory inventory,Settings settings,Observer observer){
        return analyze(inventory,settings,observer,false);
    }
    /** CLI owns its intermediate data; only the frozen result escapes the analysis stage. */
    public static AnalysisSnapshot analyzeForPublication(Inventory inventory,Settings settings,Observer observer){
        return analyze(inventory,settings,observer,true).snapshot;
    }
    private static Result analyze(Inventory inventory,Settings settings,Observer observer,boolean owned){
        Objects.requireNonNull(inventory);Objects.requireNonNull(settings);Objects.requireNonNull(observer);checkCancellation();
        String baseUrl=settings.baseUrl.isEmpty()?null:settings.baseUrl;
        observer.start("XML 선언 수집");
        AnalysisResult result=new AnalysisEngine(settings).collectForPipeline(inventory);
        checkCancellation();observer.complete("XML 선언 수집", "선언 " + result.declarations.size() + " / 진단 " + result.diagnostics.size());
        observer.start("Java 구문·API 분석");
        ProjectStructure structure=new ProjectStructure(settings);
        List<Diagnostic> structureDiagnostics=new ArrayList<>();List<SemanticEntry> projectRows=structure.analyzeSemantic(inventory,structureDiagnostics);
        DdlCatalog ddl=new DdlCatalog(settings,structure);
        List<Diagnostic> ddlDiagnostics=new ArrayList<>();
        List<SemanticEntry> ddlRows=ddl.analyzeSemantic(inventory,ddlDiagnostics);
        SpecAnalyzer specs=new SpecAnalyzer(settings);
        specs.collect(inventory,structureDiagnostics,structure);
        SemanticResult sourceResult=new JavaSourceAnalyzer(settings).analyzeSemantic(inventory,baseUrl,structure,observer,specs,ddl);
        sourceResult.diagnostics.addAll(structureDiagnostics);
        checkCancellation();observer.complete("Java 구문·API 분석", "파싱 " + sourceResult.parsed + " / 실패 " + sourceResult.failed);
        observer.start("Swagger 명세 대조");
        specs.compareSources(sourceResult,structure);
        for(SemanticEntry api:sourceResult.rows)if(api.apiBoundary!=null){
            api.apiBoundary=api.apiBoundary.compareSpecification(api.specSecurity);
            if(api.apiBoundary.specComparison!=io.javaapplicationanalyzer.model.SpecSecurity.Comparison.ABSENT)
                api.add("ACCESS_DETAIL","소스·로컬 명세 인증 조건 / "+api.apiBoundary.specComparison);
            if(api.apiBoundary.manualCall&&api.syntheticRequest!=null){
                api.syntheticRequest=api.syntheticRequest.manual();
                api.add("CALL_READY",api.apiBoundary.permission.equals("접근 차단")?"소스 접근 차단 조건 확인":"인증·권한의 적용 조건을 테스트 환경에서 확인");
            }
        }
        checkCancellation();observer.complete("Swagger 명세 대조", "진단 " + sourceResult.diagnostics.size());
        observer.start("SQL·DDL 분석");
        if(!settings.profile.isEmpty())sourceResult.diagnostics.add(new Diagnostic("PROFILE_UNRESOLVED","",Confidence.UNSUPPORTED,"프로필 이름만 확인; 대상 런타임 설정 합성 미지원","실제 활성 설정을 별도 검토하세요."));
        SqlSourceAnalyzer sqlAnalyzer=new SqlSourceAnalyzer(settings,structure,ddl);
        List<SemanticEntry> sqlRows=sqlAnalyzer.analyzeSemantic(inventory,sourceResult.diagnostics);
        sqlRows.addAll(sourceResult.sqlRows);
        sourceResult.diagnostics.addAll(ddlDiagnostics);sourceResult.rows.addAll(ddlRows);ddl.enrichSemantic(sqlRows);
        Map<String,RuleScopeProof> xmlProofs=sqlAnalyzer.xmlRuleProofs(inventory);
        RuleScopeProof javaSqlProof = sourceResult.ruleScopeProofs.get(SqlRuleCoverage.UNBOUNDED);
        RuleScopeProof xmlSqlProof = xmlProofs.get(SqlRuleCoverage.UNBOUNDED);
        if (javaSqlProof == null || xmlSqlProof == null) throw new IllegalStateException("Missing SQL rule scope proof");
        boolean sqlScopeComplete = javaSqlProof.enumerationComplete && xmlSqlProof.enumerationComplete;
        sqlAnalyzer.linkSemantic(sourceResult.rows,sqlRows,sourceResult.objectAccessCoverage,sqlScopeComplete);sourceResult.rows.addAll(sqlRows);
        RuleScopeProof storageProof=sqlAnalyzer.storageCoverage(sqlRows,sqlScopeComplete);
        for(SemanticEntry row:sqlRows)sourceResult.diagnostics.addAll(row.analysisDiagnostics);
        checkCancellation();observer.complete("SQL·DDL 분석", "SQL 레코드 " + sqlRows.size());
        observer.start("설정·프로젝트 분석");
        ConfigRiskAnalyzer.Scan config=new ConfigRiskAnalyzer(settings).scanSemantic(inventory,sourceResult.diagnostics);
        sourceResult.rows.addAll(config.entries);
        Map<String,List<String>> endpointHints=new HashMap<>();
        config.endpoints.forEach((file,candidates)->{
            List<String> module=endpointHints.computeIfAbsent(SourceFile.Scope.forPath(file).name()+"/"+structure.modulePath(file),key->new ArrayList<>());
            for(String candidate:candidates)module.add(candidate+" / "+file);
        });
        for(SemanticEntry row:sourceResult.rows)if(row.domain==SemanticEntry.Domain.API)
            for(String candidate:endpointHints.getOrDefault(row.sourceScope.name()+"/"+row.sourceModule,Collections.emptyList()))
                row.add("CALL_READY","소스 호출 주소 후보 / "+candidate+" / 실제 활성·주소 미확인");
        sourceResult.configCoverage=config.coverage;
        List<RuleSiteFact> combinedSites=new ArrayList<>(sourceResult.ruleSites);combinedSites.addAll(config.sites);combinedSites.addAll(sourceResult.objectAccessCoverage.sites());
        Set<String> authenticationSites=new TreeSet<>();
        Set<String> authorizationSites=new TreeSet<>();
        for(SemanticEntry row:sourceResult.rows)if(row.domain==SemanticEntry.Domain.API){
            boolean compared=row.specSecurity!=null&&row.specSecurity.resolved&&!row.accessDeclaration.isEmpty();
            RuleSiteFact site=new RuleSiteFact("API_AUTH_MISSING",row.get("ENTRY_ID"),"authentication",
                    row.get("ENTRY_SOURCE"),!settings.enabled("API_AUTH_MISSING")?RuleSiteFact.State.DISABLED:
                    compared?RuleSiteFact.State.EVALUATED:RuleSiteFact.State.UNRESOLVED);
            authenticationSites.add(site.id);
            row.ruleSites.put(site.id,site);
            combinedSites.add(site);
            boolean publicChain=Arrays.asList("permitAll","anonymous").contains(row.accessDeclaration);
            boolean authorizationResolved=!row.accessDeclaration.isEmpty()&&!row.methodAccessEvidence.isEmpty();
            RuleSiteFact authorization=new RuleSiteFact("API_AUTHZ",row.get("ENTRY_ID"),"authorization",
                    row.get("ENTRY_SOURCE"),!settings.enabled("API_AUTHZ")?RuleSiteFact.State.DISABLED:
                    authorizationResolved?RuleSiteFact.State.EVALUATED:RuleSiteFact.State.UNRESOLVED);
            authorizationSites.add(authorization.id);
            row.ruleSites.put(authorization.id,authorization);
            combinedSites.add(authorization);
            if(publicChain&&authorizationResolved&&settings.enabled("API_AUTHZ")){
                SemanticEntry review=SecurityRules.candidateEntry("API_AUTHZ",row.accessDeclarationEvidence,
                        row.get("ENTRY_ID")+":method-authz",row.accessDeclarationScope);
                review.add("REASONS","필터 "+row.accessDeclaration+" / "+row.accessDeclarationEvidence
                        +" / 메서드 인가 선언 "+row.methodAccessEvidence);
                SecurityRules.link(row,review);
            }
        }
        for(SemanticEntry sql:sqlRows)combinedSites.addAll(sql.ruleSites.values());
        sourceResult.ruleSites=FrozenValues.list(combinedSites);
        Map<String,RuleScopeProof> combinedProofs=new TreeMap<>(sourceResult.ruleScopeProofs);
        Map<String,RuleScopeProof> additionalProofs=new TreeMap<>(config.proofs);additionalProofs.putAll(xmlProofs);additionalProofs.put(ObjectAccessRuleCoverage.RULE,sourceResult.objectAccessCoverage.proof(sqlScopeComplete));
        boolean routeScopeComplete=sourceResult.failed==0&&StageCoverage.discovery(inventory).state==AnalysisCoverage.State.COMPLETE
                &&sourceResult.diagnostics.stream().noneMatch(d->d.code.startsWith("ROUTE_")||d.code.equals("JAVA_EXTRACT_LIMIT"));
        additionalProofs.put("API_AUTH_MISSING",new RuleScopeProof("API_AUTH_MISSING","DECLARED_API_AUTHENTICATION_REVIEW",
                authenticationSites,routeScopeComplete));
        additionalProofs.put("API_AUTHZ",new RuleScopeProof("API_AUTHZ","DECLARED_API_AUTHORIZATION_REVIEW",
                authorizationSites,routeScopeComplete));
        additionalProofs.put(SqlSourceAnalyzer.STORAGE_RULE,storageProof);
        additionalProofs.forEach((rule,proof)->combinedProofs.merge(rule,proof,RuleScopeProof::merge));
        sourceResult.ruleScopeProofs=FrozenValues.map(combinedProofs);
        sourceResult.sqlCoverage=StageCoverage.sqlDeclarations(combinedProofs.get(SqlRuleCoverage.UNBOUNDED),sqlRows,StageCoverage.discovery(inventory).state==AnalysisCoverage.State.COMPLETE);
        // 발견 파일과 일치하는 원천 근거에서만 모듈을 귀속한다.
        Set<String> knownFiles=new HashSet<>();for(SourceFile file:inventory.files)knownFiles.add(file.relativePath);
        for(SemanticEntry row:sourceResult.rows){
            for(String path:row.evidenceFiles)if(knownFiles.contains(path)){
                row.put("MODULE",structure.module(path));
                break;
            }
        }
        sourceResult.rows.addAll(projectRows);
        if(inventory.files.stream().allMatch(f->SourceScanner.ANALYZER_CONFIG.equals(f.kind)))
            sourceResult.diagnostics.add(new Diagnostic("NO_ANALYZABLE_INPUT","",Confidence.PARTIAL,"발견된 분석 대상 파일 없음","입력 경로 및 제외 설정을 확인하세요."));
        // 파서가 파일을 읽었다는 사실과 규칙/관계 범위 완료를 구분한다.
        Set<String> evidencedFiles=new HashSet<>();
        for(SemanticEntry row:sourceResult.rows)evidencedFiles.addAll(row.evidenceFiles);
        for(SourceFile file:inventory.files)if(file.kind.equals("XML")||file.kind.equals("CONFIG")||file.kind.equals("BUILD")||file.kind.equals("JSON")){
            if(!evidencedFiles.contains(file.relativePath))sourceResult.diagnostics.add(new Diagnostic("INPUT_SEMANTICS_UNRESOLVED",file.relativePath,Confidence.PARTIAL,file.kind+" 입력의 의미/적용 근거 미확인","지원 구문과 실제 적용 여부를 확인하세요."));
        }
        checkCancellation();
        specs.protectPublishedMetadata(sourceResult);
        java.time.LocalDate date=java.time.LocalDate.now(java.time.ZoneOffset.UTC);
        JavaSourceAnalyzer.Result publicResult=owned?null:JavaSourceAnalyzer.Result.project(sourceResult);
        AnalysisSnapshot snapshot=AnalysisSnapshot.prepareSemantic(result,sourceResult,settings,date);
        checkCancellation();observer.complete("설정·프로젝트 분석", "레코드 " + sourceResult.rows.size() + " / 진단 " + sourceResult.diagnostics.size());
        return new Result(result,publicResult,snapshot);
    }
    private static void checkCancellation(){RunCancellation.check();}
}
