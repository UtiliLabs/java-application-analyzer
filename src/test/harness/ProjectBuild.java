import java.io.*;
import java.nio.file.*;
import java.nio.charset.StandardCharsets;
import java.nio.charset.Charset;
import java.time.LocalDateTime;
import java.util.*;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.TimeUnit;
import java.util.jar.*;
import java.util.stream.Stream;
import javax.tools.*;

/** JDK 21만으로 컴파일·회귀·재현 가능한 JAR를 생성한다. 운영체제 셸이나 외부 빌드 도구를 호출하지 않는다. */
public final class ProjectBuild {
    private static final Path ROOT = Path.of("").toAbsolutePath().normalize();
    private static final String VERSION = "0.1.0";
    private static final String[] TESTS = {
        "io.javaapplicationanalyzer.BootstrapTest",
        "io.javaapplicationanalyzer.AnalysisIntegrationTest",
        "io.javaapplicationanalyzer.AdvancedAnalysisTest",
        "io.javaapplicationanalyzer.PrivacyPolicyTest",
        "io.javaapplicationanalyzer.SpecAnalysisTest",
        "io.javaapplicationanalyzer.analysis.SpecConstraintBoundaryTest",
        "io.javaapplicationanalyzer.ReleaseHardeningTest",
        "io.javaapplicationanalyzer.ReportContractTest",
        "io.javaapplicationanalyzer.ConsolidatedBoundaryTest",
        "io.javaapplicationanalyzer.CompleteContractTest",
        "io.javaapplicationanalyzer.SourceSafetyTest",
        "io.javaapplicationanalyzer.RequestExportTest",
        "io.javaapplicationanalyzer.ImpactAndPlanTest",
        "io.javaapplicationanalyzer.RequestTypesTest",
        "io.javaapplicationanalyzer.RouteStatusTest",
        "io.javaapplicationanalyzer.ScopeAndExpressionTest",
        "io.javaapplicationanalyzer.BranchFlowTest",
        "io.javaapplicationanalyzer.ReportIntegrityTest",
        "io.javaapplicationanalyzer.report.OutputBatchTest",
        "io.javaapplicationanalyzer.CryptoEvidenceTest",
        "io.javaapplicationanalyzer.TransportXmlSecurityTest",
        "io.javaapplicationanalyzer.CliUsabilityTest",
        "io.javaapplicationanalyzer.DtoInheritanceTest",
        "io.javaapplicationanalyzer.FormMultipartTest",
        "io.javaapplicationanalyzer.UserPolicyTest",
        "io.javaapplicationanalyzer.MapperFlowTest",
        "io.javaapplicationanalyzer.FeignFlowTest",
        "io.javaapplicationanalyzer.HtmlFileFlowTest",
        "io.javaapplicationanalyzer.MessageCacheFlowTest",
        "io.javaapplicationanalyzer.NestedDtoFlowTest",
        "io.javaapplicationanalyzer.PolicyAuditTest",
        "io.javaapplicationanalyzer.EntityResponseTest",
        "io.javaapplicationanalyzer.SpringAccessTest",
        "io.javaapplicationanalyzer.analysis.JavaParserAdapterTest",
        "io.javaapplicationanalyzer.analysis.CoreEngineTest",
        "io.javaapplicationanalyzer.analysis.LoopFlowTest",
        "io.javaapplicationanalyzer.analysis.LoopRegionExecutorTest",
        "io.javaapplicationanalyzer.analysis.SwitchRegionExecutorTest",
        "io.javaapplicationanalyzer.analysis.ValueSwitchRegionTest",
        "io.javaapplicationanalyzer.analysis.ArrayConstantPolicyTest",
        "io.javaapplicationanalyzer.analysis.CallCoverageTest",
        "io.javaapplicationanalyzer.analysis.CallEffectsTest",
        "io.javaapplicationanalyzer.analysis.GenericValueDomainTest",
        "io.javaapplicationanalyzer.analysis.StructuredCallEffectTest",
        "io.javaapplicationanalyzer.analysis.VirtualDispatchEffectTest",
        "io.javaapplicationanalyzer.analysis.ClosedDispatchEffectTest",
        "io.javaapplicationanalyzer.analysis.IdentityHeapTest",
        "io.javaapplicationanalyzer.analysis.ObjectLayoutIndexTest",
        "io.javaapplicationanalyzer.analysis.CompletionFlowTest",
        "io.javaapplicationanalyzer.analysis.ResourceFlowTest",
        "io.javaapplicationanalyzer.analysis.LabeledFlowTest",
        "io.javaapplicationanalyzer.analysis.EngineScopeTest",
        "io.javaapplicationanalyzer.analysis.FlowPathTest",
        "io.javaapplicationanalyzer.analysis.ValueEvaluatorTest",
        "io.javaapplicationanalyzer.analysis.BooleanSemanticsTest",
        "io.javaapplicationanalyzer.analysis.PathValueSemanticsTest",
        "io.javaapplicationanalyzer.analysis.CallInputFactsTest",
        "io.javaapplicationanalyzer.analysis.InvocationFlowTest",
        "io.javaapplicationanalyzer.analysis.AnalysisCompletionProofTest",
        "io.javaapplicationanalyzer.analysis.StageCoverageTest",
        "io.javaapplicationanalyzer.analysis.ExecutionCoverageTest",
        "io.javaapplicationanalyzer.analysis.ExpressionInvalidationTest",
        "io.javaapplicationanalyzer.analysis.CallSiteCoverageTest",
        "io.javaapplicationanalyzer.analysis.DtoShapeAnalyzerTest",
        "io.javaapplicationanalyzer.analysis.TransportRuleScopeTest",
        "io.javaapplicationanalyzer.analysis.WebRuleScopeTest",
        "io.javaapplicationanalyzer.analysis.SqlRuleScopeTest",
        "io.javaapplicationanalyzer.analysis.SqlInputRuleScopeTest",
        "io.javaapplicationanalyzer.analysis.ObjectAccessRuleScopeTest",
        "io.javaapplicationanalyzer.analysis.CsrfRuleScopeTest",
        "io.javaapplicationanalyzer.analysis.RequestBodyRuleScopeTest",
        "io.javaapplicationanalyzer.analysis.SinkFlowAnalyzerTest",
        "io.javaapplicationanalyzer.analysis.SinkRuleScopeTest",
        "io.javaapplicationanalyzer.analysis.StandardReceiverTest",
        "io.javaapplicationanalyzer.analysis.HtmlReturnRuleScopeTest",
        "io.javaapplicationanalyzer.analysis.ExcessResponseRuleScopeTest",
        "io.javaapplicationanalyzer.analysis.SyntaxSemanticProbeTest",
        "io.javaapplicationanalyzer.analysis.PatternRouteTest",
        "io.javaapplicationanalyzer.analysis.RuleObservationTest",
        "io.javaapplicationanalyzer.cli.LauncherTest"
    };

    public static void main(String[] args) throws Exception {
        // 부트스트랩 자체는 제품 클래스가 아직 컴파일되지 않은 상태에서도 실행되어야 한다.
        // 따라서 JVM 표준 스트림 우선, 한글 불가 시 UTF-8이라는 동일 정책을 적용한다.
        args=configureConsole(args);
        if (!Files.isRegularFile(ROOT.resolve("src/main/java/io/javaapplicationanalyzer/BuildInfo.java"))) {
            throw new IOException("프로젝트 루트에서 실행하세요.");
        }
        if (args.length == 1 && args[0].equals("clean-legacy")) { cleanLegacy(); return; }
        if (Runtime.version().feature() < 21) throw new IllegalStateException("빌드는 JDK 21 이상 필요");
        if(args.length==0){build(Arrays.asList(TESTS),false);return;}
        if(args.length>1&&args[0].equals("--targeted")){
            LinkedHashSet<String> selected=new LinkedHashSet<>();Set<String> allowed=new HashSet<>(Arrays.asList(TESTS));
            for(int i=1;i<args.length;i++)if(!allowed.contains(args[i])||!selected.add(args[i]))throw new IllegalArgumentException("등록된 시험 클래스만 중복 없이 지정하세요.");
            build(new ArrayList<>(selected),true);return;
        }
        throw new IllegalArgumentException("사용법: java src/test/harness/ProjectBuild.java [clean-legacy | --targeted <등록 시험 클래스...>]");
    }

    private static String[] configureConsole(String[] args) throws IOException {
        List<String> remaining=new ArrayList<>(); Charset chosen=null; boolean seen=false;
        for(int i=0;i<args.length;i++){
            if(!"--console-encoding".equals(args[i])){remaining.add(args[i]);continue;}
            if(seen||i+1>=args.length)throw new IllegalArgumentException("--console-encoding AUTO|UTF-8|MS949|EUC-KR");
            seen=true;String name=args[++i].toUpperCase(Locale.ROOT);
            if(!"AUTO".equals(name)){
                if(!Arrays.asList("UTF-8","MS949","EUC-KR").contains(name))throw new IllegalArgumentException("--console-encoding AUTO|UTF-8|MS949|EUC-KR");
                chosen=Charset.forName(name);
            }
        }
        Charset out=chosen==null?consoleFallback(false):chosen, err=chosen==null?consoleFallback(true):chosen;
        if(out!=null)System.setOut(new PrintStream(System.out,true,out.name()));
        if(err!=null)System.setErr(new PrintStream(System.err,true,err.name()));
        return remaining.toArray(String[]::new);
    }
    private static Charset consoleFallback(boolean error){
        String name=System.getProperty(error?"stderr.encoding":"stdout.encoding");
        if(name==null)name=System.getProperty(error?"sun.stderr.encoding":"sun.stdout.encoding");
        Charset charset=Charset.defaultCharset();
        if(name!=null)try{charset=Charset.forName(name);}catch(IllegalArgumentException ignored){/* JVM 기본값 사용 */}
        return charset.newEncoder().canEncode("한글")?null:StandardCharsets.UTF_8;
    }

    /** 지정된 프로젝트 소유 경로에 링크가 포함되어 있으면 변경하지 않는다. */
    private static Path safe(String relative) throws IOException {
        Path current = ROOT;
        for (Path part : Path.of(relative)) {
            current = current.resolve(part);
            if (Files.isSymbolicLink(current)) throw new IOException("링크 경로 거부: " + relative);
        }
        return current;
    }

    /** 폐기 목록의 원본 해시 일치 파일만 삭제한다. 임의 이름 및 사용자 변경은 보존한다. */
    private static void cleanLegacy() throws IOException {
        Map<String,String> allowed=Map.of(
            "src/main/java/io/javaapplicationanalyzer/analysis/JavaSyntaxBridge.java", "a2ad2b040f22e8afeec036175cea61cf5068eed639aa7c238452b38864fb57f8",
            "src/test/java/io/javaapplicationanalyzer/analysis/JavaSyntaxBridgeTest.java", "a778d99d304643e9f902e32c24cd8066fd63212d85c386f8c5c48de28d4a8659",
            "internal/qa-native/ParserProbe.java", "08260755d9b944b93c91f59ecf930806261ee6ef125dfdb8b54e40ab8da63ac0",
            "src/main/java/io/javaapplicationanalyzer/report/PreparedAnalysis.java", "5cdbb6ba60cf6cdaf1ec2e1b34e8e888785bfd004d943ec07542a2422b53fa08",
            "src/main/java/io/javaapplicationanalyzer/report/PolicyAudit.java", "7e57084e02e4793cbacbf63f63a43be587e8b0b0455c48d6bb6b0a6d33f98d83");
        if(!ROOT.toRealPath().equals(ROOT)||!Files.isRegularFile(safe("REQUIREMENTS.md"),LinkOption.NOFOLLOW_LINKS))throw new IOException("프로젝트 루트 확인 실패");
        List<Path> pending=new ArrayList<>();
        for(String name:new TreeSet<>(allowed.keySet())){
            Path file=safe(name);
            if(Files.notExists(file,LinkOption.NOFOLLOW_LINKS))continue;
            verifyRetired(file,allowed.get(name));pending.add(file);
        }
        for(Path file:pending){String name=ROOT.relativize(file).toString().replace(File.separatorChar,'/');verifyRetired(safe(name),allowed.get(name));Files.delete(file);System.out.println("삭제: "+name);}
        System.out.println("검증된 폐기 파일 정리 완료; 나머지 파일 보존");
    }
    private static void verifyRetired(Path file,String expected)throws IOException{
        if(!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS)||!file.toRealPath().equals(file))throw new IOException("일반 프로젝트 파일 아님: "+file);
        // Retired sources are bounded; never read an arbitrary large replacement.
        if(Files.size(file)>4*1024*1024)throw new IOException("원본과 다른 파일 보존: "+file);
        try{
            String actual=HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
            if(!expected.equals(actual))throw new IOException("원본과 다른 파일 보존: "+file);
        }catch(java.security.NoSuchAlgorithmException e){throw new IOException(e);}
    }

    private static List<Path> files(Path directory) throws IOException {
        try (Stream<Path> walk = Files.walk(directory)) {
            return walk.filter(p -> Files.isRegularFile(p, LinkOption.NOFOLLOW_LINKS)).sorted().toList();
        }
    }

    /** 새 컴파일 결과만 사용하며 테스트 실패 시 기존 JAR를 교체하지 않는다. */
    private static void build(List<String> tests,boolean targeted) throws Exception {
        String base=targeted?"build/targeted":"build";
        Path work=safe(base+"/bootstrap"),libs=safe(base+"/libs"),main=work.resolve("main"),testClasses=work.resolve("test");
        if(targeted)System.out.println("표적 개발 빌드: "+tests.size()+"/"+TESTS.length+" 클래스 (출시 검증 아님; 정식 JAR 미변경)");
        if (Files.exists(work)) {
            try (Stream<Path> walk = Files.walk(work)) {
                for (Path p : walk.sorted(Comparator.reverseOrder()).toList()) Files.delete(p);
            }
        }
        Files.createDirectories(main); Files.createDirectories(testClasses); Files.createDirectories(libs);
        Path parser = safe("lib/javaparser-core-3.27.1.jar");
        String digest = HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(parser)));
        if(!digest.equals("7ae10d11c5388060a7bf93b721600b951f5585f3782778b6d0555160680d35f8"))throw new IOException("JavaParser build input SHA-256 mismatch");
        compile(ROOT.resolve("src/main/java"), main, parser.toString());
        Path resources = ROOT.resolve("src/main/resources");
        for (Path p : files(resources)) {
            Path target = main.resolve(resources.relativize(p));
            Files.createDirectories(target.getParent()); Files.copy(p, target);
        }
        compile(ROOT.resolve("src/test/java"), testClasses, main+File.pathSeparator+parser);
        Path harness = work.resolve("harness"); Files.createDirectories(harness);
        compile(ROOT.resolve("src/test/runtime"), harness, null);
        // 자식 JVM은 ROOT에서 시작한다. 체크아웃 절대경로를 런처 인자로 전달하지 않는다.
        String classpath = String.join(File.pathSeparator, ROOT.relativize(harness).toString(),
                ROOT.relativize(main).toString(), ROOT.relativize(testClasses).toString(), ROOT.relativize(parser).toString());
        for (String test : tests) run("-cp", classpath, "HarnessChild", test);
        Path meta = main.resolve("META-INF"); Files.createDirectories(meta);
        for (String name : new String[]{"LICENSE", "NOTICE"}) Files.copy(ROOT.resolve(name), meta.resolve(name));
        Path target = libs.resolve("java-application-analyzer-" + VERSION + ".jar");
        Path staging = Files.createTempFile(libs, ".jaa-build-", ".jar");
        try {
            try (JarOutputStream jar = new JarOutputStream(Files.newOutputStream(staging))) {
                jar.setLevel(9);
                String manifest = "Manifest-Version: 1.0\r\nMain-Class: io.javaapplicationanalyzer.cli.Launcher\r\nImplementation-Version: " + VERSION + "\r\n\r\n";
                entry(jar, "META-INF/MANIFEST.MF", manifest.getBytes(java.nio.charset.StandardCharsets.UTF_8));
                Set<String> names=new HashSet<>();names.add("META-INF/MANIFEST.MF");
                for (Path p : files(main)) {
                    String name = main.relativize(p).toString().replace(File.separatorChar, '/');
                    byte[] data = Files.readAllBytes(p);
                    if (name.endsWith(".class") && (data.length < 8 || data[6] != 0 || data[7] != 52)) throw new IOException("Java 8 class 아님: " + name);
                    if(!names.add(name))throw new IOException("Duplicate JAR entry: "+name);
                    entry(jar, name, data);
                }
                try(JarFile dependency=new JarFile(parser.toFile(),true)){
                    List<JarEntry> entries=Collections.list(dependency.entries());entries.sort(Comparator.comparing(JarEntry::getName));
                    for(JarEntry e:entries){String name=e.getName();if(e.isDirectory()||name.equals("META-INF/MANIFEST.MF"))continue;
                        if(!(name.startsWith("com/github/javaparser/")||name.startsWith("META-INF/maven/com.github.javaparser/javaparser-core/")))throw new IOException("Unexpected parser entry: "+name);
                        if(!names.add(name))throw new IOException("Duplicate parser entry: "+name);
                        byte[] data;try(InputStream in=dependency.getInputStream(e)){data=in.readAllBytes();}
                        if(name.endsWith(".class")&&(data.length<8||data[6]!=0||data[7]!=52))throw new IOException("Java 8 parser class required: "+name);
                        entry(jar,name,data);
                    }
                }
            }
            String stagedJar = ROOT.relativize(staging).toString();
            verifyEngineBoundary(staging);
            run("-jar", stagedJar, "--console-encoding", "UTF-8", "--version");
            run("-cp", ROOT.relativize(harness).toString(), "HarnessChild", "RuntimeSmoke", stagedJar);
            try { Files.move(staging, target, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING); }
            catch (AtomicMoveNotSupportedException e) { throw new IOException("원자적 JAR 게시 미지원: 기존 JAR 보존", e); }
            System.out.println("빌드 완료: " + ROOT.relativize(target));
        } finally { Files.deleteIfExists(staging); }
    }

    /** 배포 바이트코드에서 공통 엔진의 전이 의존성을 검사한다. */
    private static void verifyEngineBoundary(Path jar)throws IOException{
        String product="io.javaapplicationanalyzer.";
        String analysis=product+"analysis.";
        String[] roots={"JavaAstParser","JavaDeclarationIndex","DeclaredTypeResolver","InvocationResolver",
                "ConstructorResolver","TypeHierarchy","RuntimeTypeRelations","ValueEvaluator",
                "MethodExecutionEngine","MethodInvocationEngine","FlowPath","IdentityHeap","CallEffects"};
        java.util.spi.ToolProvider jdeps=java.util.spi.ToolProvider.findFirst("jdeps")
                .orElseThrow(()->new IOException("JDK jdeps 도구 필요"));
        StringWriter out=new StringWriter(),err=new StringWriter();
        int status=jdeps.run(new PrintWriter(out),new PrintWriter(err),"--multi-release","base",
                "-verbose:class","-filter:none",jar.toString());
        if(status!=0)throw new IOException("엔진 의존성 검사 실패\n"+err);
        Map<String,Set<String>> edges=new HashMap<>();
        java.util.regex.Pattern edge=java.util.regex.Pattern.compile("^\\s+(\\S+)\\s+->\\s+(\\S+)\\s+.*$");
        for(String line:out.toString().split("\\R")){
            java.util.regex.Matcher match=edge.matcher(line);
            if(match.matches()&&match.group(1).startsWith(product)&&match.group(2).startsWith(product))
                edges.computeIfAbsent(match.group(1),key->new HashSet<>()).add(match.group(2));
        }
        Set<String> forbidden=new HashSet<>(Arrays.asList("JavaAnalysisSession","JavaSourceAnalyzer","ProjectStructure",
                "SemanticEntry","SemanticGraph","SecurityRules","SpecAnalyzer","SpringAccessAnalyzer","SpringRouteAnalyzer",
                "PrivacyClassifier","DtoShapeAnalyzer","ServletResponseFlow","ResponseRuleCoverage","SinkRuleCoverage",
                "SqlFactBuilder","ProjectSqlCatalog","DataOrigin","LegacyRowBridge"));
        Deque<String> pending=new ArrayDeque<>();
        Map<String,String> parent=new HashMap<>();
        for(String root:roots){
            String name=analysis+root;
            if(!edges.containsKey(name))throw new IOException("엔진 의존성 기준 클래스 확인 실패 "+name);
            pending.add(name);
            parent.put(name,null);
            for(String nameInJar:edges.keySet())if(nameInJar.startsWith(name+"$")){
                pending.add(nameInJar);
                parent.putIfAbsent(nameInJar,name);
            }
        }
        while(!pending.isEmpty()){
            String item=pending.removeFirst();
            for(String next:edges.getOrDefault(item,Collections.emptySet())){
                String top=next.startsWith(analysis)?next.substring(analysis.length()).split("\\$",2)[0]:"";
                if(forbidden.contains(top)||next.startsWith(product+"report.")||next.startsWith(product+"request.")
                        ||next.startsWith(product+"cli.")||next.startsWith(product+"config.Settings")){
                    List<String> path=new ArrayList<>();
                    for(String node=item;node!=null;node=parent.get(node))path.add(node);
                    Collections.reverse(path);
                    path.add(next);
                    throw new IOException("공통 엔진의 역방향 의존성 "+String.join(" -> ",path));
                }
                if(!parent.containsKey(next)){
                    parent.put(next,item);
                    pending.addLast(next);
                }
            }
        }
        System.out.println("Common engine dependency boundary: PASS ("+parent.size()+" reachable classes)");
    }

    private static void compile(Path source, Path destination, String cp) throws IOException {
        JavaCompiler compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) throw new IOException("JDK 컴파일러 필요");
        List<String> args = new ArrayList<>(List.of("--release", "8", "-encoding", "UTF-8", "-proc:none", "-d", destination.toString()));
        if (cp != null) args.addAll(List.of("-classpath", cp)); else args.addAll(List.of("-classpath", destination.toString()));
        List<Path> sources=files(source).stream().filter(p->p.toString().endsWith(".java")).toList();
        // javac 진단도 바이트 재인코딩 없이 부모 콘솔의 문자 출력 정책을 사용한다.
        Writer diagnostic=new Writer(){
            @Override public void write(char[] c,int off,int len){System.err.print(new String(c,off,len));}
            @Override public void flush(){System.err.flush();}
            @Override public void close(){flush();}
        };
        try(StandardJavaFileManager manager=compiler.getStandardFileManager(null,Locale.ROOT,StandardCharsets.UTF_8)){
            if(!Boolean.TRUE.equals(compiler.getTask(diagnostic,manager,null,args,null,manager.getJavaFileObjectsFromPaths(sources)).call()))throw new IOException("컴파일 실패: " + source);
        }
    }

    private static void entry(JarOutputStream jar, String name, byte[] bytes) throws IOException {
        JarEntry entry = new JarEntry(name); entry.setTimeLocal(LocalDateTime.of(2026, 1, 1, 0, 0));
        jar.putNextEntry(entry); jar.write(bytes); jar.closeEntry();
    }

    /** 명령 인자는 배열로 전달하고 셸 실행·문자열 명령 조합은 하지 않는다. */
    private static void run(String... args) throws Exception {
        List<String> command = new ArrayList<>();
        command.add(Path.of(System.getProperty("java.home"), "bin", File.separatorChar == '\\' ? "java.exe" : "java").toString());
        command.addAll(Arrays.asList(args));
        ProcessBuilder builder = new ProcessBuilder(command).directory(ROOT.toFile());
        // POSIX의 ASCII 기본 로캘에서 한글 파일 경로가 손실되지 않도록 UTF-8 로캘을 요청한다.
        // Windows의 Unicode 경로 처리나 이미 설정된 UTF-8 환경은 변경하지 않는다.
        if (File.separatorChar == '/' && java.nio.charset.Charset.forName(System.getProperty("native.encoding", "UTF-8")).equals(java.nio.charset.StandardCharsets.US_ASCII)) {
            builder.environment().put("LC_ALL", "C.UTF-8");
        }
        Process process = builder.start();
        // 자식 통신은 UTF-8, 사용자 콘솔은 부모 JVM의 각 PrintStream에 위임한다.
        // stdout/stderr를 별도로 동시에 소비해 파이프 버퍼 교착을 막는다.
        ConcurrentLinkedQueue<IOException> failures = new ConcurrentLinkedQueue<>();
        Thread out = pump(process.getInputStream(), System.out, failures), err = pump(process.getErrorStream(), System.err, failures);
        try {
            if (!process.waitFor(240, TimeUnit.SECONDS)) throw new IOException("실행 시간 초과: " + Arrays.toString(args));
            out.join(10000); err.join(10000);
            if(out.isAlive() || err.isAlive() || !failures.isEmpty()) throw new IOException("자식 JVM 출력 수신 실패", failures.peek());
            if (process.exitValue() != 0) throw new IOException("실행 실패: " + Arrays.toString(args) + " / " + process.exitValue());
        } finally {
            if (process.isAlive() && !process.destroyForcibly().waitFor(10, TimeUnit.SECONDS)) {
                throw new IOException("자식 JVM 종료 실패");
            }
            process.getInputStream().close(); process.getErrorStream().close(); process.getOutputStream().close();
        }
    }
    /** 통신 인코딩 불일치는 조용히 대체하지 않고 빌드 오류로 처리한다. */
    private static Thread pump(InputStream input, PrintStream target, Queue<IOException> failures) {
        Thread thread = new Thread(() -> {
            try (Reader reader = new InputStreamReader(input, StandardCharsets.UTF_8.newDecoder())) {
                char[] buffer = new char[4096]; int n;
                while ((n = reader.read(buffer)) != -1) { target.print(new String(buffer, 0, n)); target.flush(); }
            } catch (IOException ex) { failures.add(ex); }
        }, "jaa-child-output");
        thread.setDaemon(true); thread.start(); return thread;
    }
}
