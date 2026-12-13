package io.javaapplicationanalyzer.cli;

import io.javaapplicationanalyzer.BuildInfo;
import io.javaapplicationanalyzer.analysis.*;
import io.javaapplicationanalyzer.config.*;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.report.*;
import java.io.*;
import java.nio.file.*;
import java.time.Instant;
import java.util.*;

/** 명령행 진입점. 옵션 검증, 탐색, 부분 분석, 결과 출력을 조정한다. */
public final class JaaCli {
    /** 정적 진입점 전용 클래스이므로 인스턴스를 만들지 않는다. */
    private JaaCli() { }
    /** 콘솔과 입력 인코딩을 분리하고 종료 코드를 운영체제에 전달한다. */
    public static void main(String[] args) {
        Launcher.main(args);
    }
    /**
     * JVM 종료 없이 CLI를 수행한다. 테스트에서 동일한 실행 경로를 검증할 수 있다.
     *
     * @param args 명령행 인자
     * @param out 일반 출력
     * @param err 오류 출력
     * @return 0 도움말/정상 미리보기, 2 입력 오류, 3 부분 분석, 4 치명적 오류, 130 협력적 취소
     */
    public static int run(String[] args,PrintWriter out,PrintWriter err) {
        return Launcher.run(args,out,err);
    }

    static int execute(String[] args,PrintWriter out,PrintWriter err) {
        // 짧은 옵션을 정규화한 뒤 기존 검증 경로를 공유한다. 값은 변경하지 않는다.
        try { args=CliOptions.normalize(args); }
        catch(IllegalArgumentException e){err.println("JAA_INPUT: "+e.getMessage()+" --help 참조.");return 2;}
        if(args.length==0 || (args.length==1 && args[0].equals("--help"))) {
            CliOptions.help(out); return 0;
        }
        if(args.length==2&&args[0].equals("--verify-report")){
            try{ReportIntegrity.Result verified=ReportIntegrity.verify(Paths.get(args[1]));
                out.println("보고서 무결성: "+verified.matched+"/"+verified.expected+" 일치 / 기록된 분석 상태: "+verified.analysisStatus+" / 전체 실행 상태: "+verified.publicationStatus);
                for(String problem:verified.problems)err.println(problem);
                for(String failed:verified.failedOutputs)out.println("생성 실패로 기록된 산출물: "+failed);
                out.println("파일 해시 대조만 수행했습니다. 분석 정확도·전자서명·출시 승인을 의미하지 않습니다.");
                return verified.matches()?0:3;
            }catch(IOException|IllegalArgumentException|SecurityException e){err.println("JAA_REPORT_VERIFY: 결과 경로 또는 manifest 형식·접근 권한을 확인하세요.");return 2;}
        }
        if(args.length==1 && args[0].equals("--version")) { out.println("JAA "+BuildInfo.version()); return 0; }
        if(args.length==1 && args[0].equals("--list-reports")) { out.println("Excel API 통합 분석, JSON, Postman, OpenAPI, 선택 HTML: 부분 분석 출력"); return 0; }
        if(args.length==1 && args[0].equals("--list-rules")) { for(String rule:SecurityRules.descriptions())out.println(rule); return 0; }
        if(args.length>1&&args[0].equals("--list-rules")){
            try{
                Map<String,String> opts=new LinkedHashMap<>();for(int i=1;i<args.length;i+=2){String key=args[i];if(!Arrays.asList("--source","--config","--global-config").contains(key)||i+1>=args.length||opts.put(key,args[i+1])!=null)throw new IllegalArgumentException();}
                if(!opts.containsKey("--source"))throw new IllegalArgumentException();Path root=Paths.get(opts.get("--source")).toAbsolutePath().normalize();if(Files.isSymbolicLink(root)||!Files.isDirectory(root,LinkOption.NOFOLLOW_LINKS))throw new IllegalArgumentException();
                Settings selected=Settings.load(SourceFile.checkedRealPath(root),opts);
                for(String rule:SecurityRules.descriptions(selected,ReportLanguage.of(selected.reportLanguage)::text))out.println(rule);
                return 0;
            }catch(Settings.PolicyLockError e){err.println("JAA_POLICY_LOCK_CONFLICT");return 2;}catch(IOException|IllegalArgumentException|SecurityException e){err.println("JAA_CONFIG_INVALID");return 2;}
        }
        if(args.length==3&&args[0].equals("--init-config")&&args[1].equals("--output")){try{Settings.template(Paths.get(args[2]));out.println("JAA 설정 템플릿 생성 완료");return 0;}catch(IOException|IllegalArgumentException|SecurityException e){err.println("JAA_CONFIG_OUTPUT: 새 출력 파일 경로와 권한을 확인하세요.");return 2;}}
        String problem="OPTION / 지원 옵션과 값, 중복 여부를 --help에서 확인하세요. Check options and values.";
        Path root,requested=null; boolean dry=false; String baseUrl=null; Settings settings; OutputPlan plan;
        try {
            // 미지원 옵션을 조용히 무시하면 사용자가 분석 범위를 오인할 수 있다.
            Map<String,String> opts=new HashMap<>();
            for(int i=0;i<args.length;i++) {
                String key=args[i];
                if(key.equals("--dry-run")) { if(dry)throw new IllegalArgumentException("중복 옵션"); dry=true; continue; }
                if(!Arrays.asList("--source","--output","--base-url","--format","--report","--encoding","--profile","--config","--global-config","--fail-on").contains(key)) throw new IllegalArgumentException("미지원 또는 잘못된 옵션; --help를 확인하세요.");
                if(i+1>=args.length||args[i+1].startsWith("-")||args[i+1].trim().isEmpty()||opts.containsKey(key)) throw new IllegalArgumentException("옵션 값 누락 또는 중복");
                opts.put(key,args[++i]);
            }
            problem="SOURCE_REQUIRED / --source에 분석할 디렉터리를 지정하세요. Specify a source directory.";
            if(!opts.containsKey("--source")) throw new IllegalArgumentException("--source 경로가 필요합니다.");
            // 최종 입력 루트는 실제 경로로 고정하고 출력 경로와 분리한다.
            Path source=Paths.get(opts.get("--source")).toAbsolutePath().normalize();
            problem="SOURCE_PATH / 입력 경로와 상위 디렉터리를 확인하세요. Check the source path.";
            java.nio.file.attribute.BasicFileAttributes attrs;
            try{
                attrs=Files.readAttributes(source,java.nio.file.attribute.BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
            }catch(NoSuchFileException missing){
                return inputError(err,"SOURCE_MISSING / 입력 경로가 없습니다. 존재하는 디렉터리를 지정하세요. Source not found.");
            }
            if(attrs.isSymbolicLink()||attrs.isOther())
                return inputError(err,"SOURCE_LINK / 링크 대신 실제 디렉터리를 지정하세요. Use a directory without links.");
            if(!attrs.isDirectory())
                return inputError(err,"SOURCE_FILE / 일반 파일 대신 프로젝트 디렉터리를 지정하세요. Expected a directory.");
            if(!Files.isReadable(source))throw new AccessDeniedException("source");
            problem="SOURCE_LINK / 입력과 상위 경로의 링크 및 접근 권한을 확인하세요. Check links and permissions.";
            root=SourceFile.checkedRealPath(source);
            problem="OUTPUT_PATH / 쓰기 가능한 새 디렉터리를 선택하세요. Use a new writable directory.";
            if(opts.containsKey("--output")) requested=Paths.get(opts.get("--output"));
            else { if(root.getParent()==null) throw new IllegalArgumentException("파일시스템 전체가 아닌 프로젝트를 지정하세요."); requested=root.getParent().resolve("jaa-report").resolve(root.getFileName()).resolve(Instant.now().toEpochMilli()+"-"+UUID.randomUUID()); }
            OutputDirectory.validate(root,requested);
            if(opts.containsKey("--profile")&&!Settings.validProfile(opts.get("--profile")))
                return inputError(err,"PROFILE / --profile은 영문·숫자·점·밑줄·하이픈 1~80자입니다. Use 1-80 ASCII letters, digits, dot, underscore or hyphen.");
            if(opts.containsKey("--format")){
                problem="FORMAT / --format 선택값을 확인하세요. Choose from "+OutputPlan.FORMATS;
                new OutputPlan(opts.get("--format"),null);
            }
            if(opts.containsKey("--report")){
                problem="REPORT / --report 선택값을 확인하세요. Choose all or "+OutputPlan.REPORTS;
                new OutputPlan(null,opts.get("--report"));
            }
            problem="CONFIG / 설정 파일 경로, 인코딩, 항목과 값의 범위를 확인하세요. Check configuration and value ranges.";
            settings=Settings.load(root,opts);plan=settings.output;
            problem="BASE_URL / 테스트 주소 형식을 확인하세요. Check the test base URL.";
            baseUrl=settings.baseUrl.isEmpty()?null:settings.baseUrl; if(baseUrl!=null)io.javaapplicationanalyzer.request.RequestSample.buildUrl(baseUrl,"/",Collections.emptyMap(),Collections.emptyMap());
        } catch(Settings.PolicyLockError e){err.println("JAA_POLICY_LOCK_CONFLICT: 조직 잠금 규칙은 하위 설정에서 비활성화·위험도 하향·예외 처리할 수 없습니다. 전역·루트·명시 설정의 충돌을 수정하세요.");return 2;} catch(Yaml.YamlError e){err.println("JAA_CONFIG: "+e.code()+" at "+e.line()+":"+e.column());return 2;}
        catch(OutputDirectory.InvalidOutputPath e){
            return inputError(err,e.code+" / "+e.getMessage()+" 입력 외부의 빈 디렉터리를 선택하세요. Choose an empty directory outside the source.");
        }catch(AccessDeniedException|SecurityException denied){
            return inputError(err,"ACCESS_DENIED / 접근 권한이 없습니다. 디렉터리와 파일 권한을 확인하세요. Check access permissions.");
        }catch(IllegalArgumentException|IOException invalid){
            return inputError(err,problem);
        }
        AnalysisProgress progress = new AnalysisProgress(out, dry ? 1 : 7);
        try (AnalysisProgress active = progress) {
            RunCancellation.check();
            active.start("파일 탐색");
            Inventory inventory=new SourceScanner().scan(root,settings);
            RunCancellation.check();active.complete("파일 탐색", "발견 " + inventory.files.size() + " / 진단 " + inventory.diagnostics.size());
            out.println(settings.summary());out.println("발견 파일: "+inventory.files.size()+" / 제외 항목: "+inventory.excluded+" / 탐색 진단: "+inventory.diagnostics.size());
            // 미리보기는 본문 파싱·출력 디렉터리 생성 없이 종료한다.
            if(dry) {
                Set<String> moduleCandidates=new TreeSet<>();
                for(SourceFile f:inventory.files){out.println(f.kind+" "+printable(f.relativePath));String p=f.relativePath;int slash=p.lastIndexOf('/');String name=p.substring(slash+1);if(Arrays.asList("pom.xml","build.gradle","build.gradle.kts","settings.gradle","settings.gradle.kts").contains(name))moduleCandidates.add(slash<0?".":p.substring(0,slash));}
                out.println("모듈 후보(빌드 선언 파일 위치): "+printable(moduleCandidates.toString()));out.println("출력 형식: "+plan.formats+" / 보고서: "+plan.reports+" / 경로: "+(requested==null?"자동 생성":printable(requested.toString())));
                for(Diagnostic d:inventory.diagnostics) out.println(d.code+" "+printable(d.path)+" — "+d.reason);
                out.println("미리보기 완료: 파일 본문 분석 및 결과물 생성 없음."); return inventory.diagnostics.isEmpty()?0:3;
            }
            io.javaapplicationanalyzer.analysis.AnalysisSnapshot analysis=AnalysisPipeline.analyzeForPublication(inventory,settings,active);
            RunCancellation.check();
            active.start("산출물 생성 및 게시");
            try(OutputDirectory.Transaction transaction=OutputDirectory.begin(root,requested)){
                String permissionNotice=transaction.permissionNotice();
                if(!permissionNotice.isEmpty())err.println("JAA_OUTPUT_PERMISSIONS: "+permissionNotice);
                AnalysisOutcome outcome=new AnalysisReporter().write(transaction,analysis,plan,settings,permissionNotice);transaction.commit();
                active.complete("산출물 생성 및 게시", outcome==AnalysisOutcome.PARTIAL?"부분 분석 결과":"분석 결과");
                out.println((outcome==AnalysisOutcome.PARTIAL?"부분 결과 생성: ":"결과 생성: ")+printable(transaction.target().toString()));
                out.println((outcome==AnalysisOutcome.PARTIAL?"미해결 분석 범위 또는 산출물 실패가 있습니다. manifest와 진단을 확인하세요.":outcome==AnalysisOutcome.POLICY_FAILED?"위험도 정책 기준 위반.":"설정된 분석 범위 처리 완료.")+" 종료 코드 "+outcome.exitCode+".");return outcome.exitCode;
            }
        } catch(OutputDirectory.InvalidOutputPath | FileAlreadyExistsException e) {
            reportCleanup(e,err);
            if (RunCancellation.cancelled()) { err.println("JAA_CANCELLED: 분석 취소."); return 130; }
            err.println("JAA_OUTPUT: 출력 경로 또는 입력 조건을 확인하세요. 기존 결과는 덮어쓰지 않습니다.");
            return 2;
        } catch(IOException | SecurityException e) {
            reportCleanup(e,err);
            if(RunCancellation.cancelled()){err.println("JAA_CANCELLED: 분석 취소.");return 130;}
            err.println("JAA_IO: 탐색/출력 실패 / 단계 " + progress.lastStarted() + ". 권한과 디스크 공간을 확인하세요.");
            return 4;
        } catch(RuntimeException e) { return Launcher.failure(e, progress.lastStarted(), err); }
    }
    static void reportCleanup(Throwable error,PrintWriter err) {
        if(error instanceof OutputDirectory.CleanupFailure)err.println("JAA_OUTPUT_CLEANUP: "+error.getMessage()+" 출력 경로의 잔여물을 확인하고 새 경로로 재실행하세요.");
        for(Throwable suppressed:error.getSuppressed())reportCleanup(suppressed,err);
    }
    /** 파일명 등의 제어 문자가 콘솔 표시를 교란하지 않도록 치환한다. */
    private static String printable(String value) { return value.replaceAll("[\\p{Cntrl}]","?"); }
    /** 원문 경로나 예외 메시지 대신 값이 없는 분류와 복구 방법만 출력한다. */
    private static int inputError(PrintWriter err,String detail){
        err.println("JAA_INPUT: 입력/옵션/출력 경로 오류로 분석을 시작하지 못했습니다. "+detail);
        return 2;
    }
}
