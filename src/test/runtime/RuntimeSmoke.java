import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.*;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.*;
import java.util.stream.Stream;

/** Java 8 이상 실제 JVM에서 배포 JAR와 콘솔 바이트를 검증한다. */
public final class RuntimeSmoke {
    public static void main(String[] args) throws Exception {
        // AUTO의 기준은 JVM이 실제 표준 스트림에서 사용하는 문자열 인코딩이다.
        if (args.length == 1 && "--probe-console".equals(args[0])) {
            System.out.println("사용법: Java"); System.err.println("입력/옵션/출력 경로"); return;
        }
        Path releaseJar = Paths.get(args.length == 0 ? "build/libs/java-application-analyzer-0.1.0.jar" : args[0]).toAbsolutePath();
        Path work = Files.createTempDirectory("jaa-runtime-");
        try {
            // Windows JVM 런처의 ANSI 인자 변환을 거치지 않고 실제 한글 경로에서 JAR를 실행한다.
            // JAR를 임시 공간에 두면 체크아웃과 임시 폴더가 다른 드라이브에 있어도 상대경로를 쓸 수 있다.
            Path jar = Files.copy(releaseJar, work.resolve("jaa smoke.jar"));
            Path project = Files.createDirectory(work.resolve("한글 project & (경로)"));
            String sourceName = "input source & (fixture)";
            String outputName = "output result & (reports)";
            Path source = Files.createDirectory(project.resolve(sourceName));
            Path output = project.resolve(outputName);
            byte[] fixture = ("import org.springframework.web.bind.annotation.*; @RestController class Api { /** 회원 조회 */ @GetMapping(\"/members/{id}\") String get(@PathVariable String id){return id;} }").getBytes(StandardCharsets.UTF_8);
            Path file = source.resolve("회원Api.java"); Files.write(file, fixture);
            Result version = jar(work, jar, "version UTF-8", 0, "--console-encoding", "UTF-8", "--version");
            require(version.outText(StandardCharsets.UTF_8).contains("JAA 0.1.0"), "version text");
            for (String name : Arrays.asList("UTF-8", "MS949", "EUC-KR")) {
                Charset cs = Charset.forName(name);
                Result help = jar(work, jar, "help " + name, 0, "--console-encoding", name, "--help");
                require(help.outText(cs).contains("사용법: java -jar jaa.jar") && help.err.length == 0, "stdout " + name);
                require(contains(help.out, "사용법: java".getBytes(cs)), "stdout bytes " + name);
                Result error = jar(work, jar, "missing source " + name, 2, "--console-encoding", name, "--source", "nonexistent-jaatest-directory");
                require(error.errText(cs).contains("JAA_INPUT:") && error.errText(cs).contains("입력/옵션/출력 경로"), "stderr " + name);
                require(contains(error.err, "입력/옵션/출력 경로".getBytes(cs)), "stderr bytes " + name);
            }
            Result probe = run(work, new ProcessBuilder(command("-cp", System.getProperty("java.class.path"), "RuntimeSmoke", "--probe-console")),
                    "redirected JVM console probe", 0, null);
            Result automatic = jar(work, jar, "help AUTO", 0, "--help");
            require(contains(automatic.out, "사용법: ".getBytes(detect(probe.out, "사용법: Java"))), "AUTO redirected stdout");
            Result autoError = jar(work, jar, "missing source AUTO", 2, "--source", "nonexistent-jaatest-directory");
            require(contains(autoError.err, "입력/옵션/출력 경로".getBytes(detect(probe.err, "입력/옵션/출력 경로"))), "AUTO redirected stderr");
            Result pipe = pipe(work, jar);
            require(pipe.outText(StandardCharsets.UTF_8).contains("사용법: java -jar") && pipe.err.length == 0, "pipe stdout");
            require(jar(work, jar, "invalid console encoding", 2, "--console-encoding", "invalid", "--help").err.length > 0, "invalid encoding");
            require(jar(work, jar, "duplicate console encoding", 2, "--console-encoding", "UTF-8", "--console-encoding", "MS949", "--help").err.length > 0, "duplicate encoding");
            Result analysis = jar(project, jar, "Unicode working directory, relative source/output, MS949 console, UTF-8 input, all formats",
                    3, "--console-encoding", "MS949", "-e", "UTF-8", "-s", sourceName, "-o", outputName,
                    "-b", "http://localhost:8080", "-f", "xlsx,json,postman,openapi,html");
            String expectedPath = output.toRealPath().toString();
            String koreanSuffix = project.getFileName() + File.separator + outputName;
            require(analysis.outText(Charset.forName("MS949")).contains(koreanSuffix), "Korean path output in explicit encoding");
            String manifest = utf8(output.resolve("manifest.json"));
            require(manifest.matches("(?s).*\\\"apiCount\\\"\\s*:\\s*1\\s*[,}].*") && manifest.matches("(?s).*\\\"status\\\"\\s*:\\s*\\\"PARTIAL\\\".*"), "Runtime contract");
            require(utf8(output.resolve("analysis-result.json")).contains("/members/{id}")&&utf8(output.resolve("analysis-result.json")).contains("회원 조회"), "report UTF-8 independent of console");
            for (String name : Arrays.asList("01-API-Analysis.xlsx",
                    "analysis-result.json", "postman_collection.json", "openapi.json", "index.html")) {
                require(Files.size(output.resolve(name)) > 0, "requested artifact " + name);
            }
            // 모든 기본/선택 텍스트 산출물과 OOXML의 실제 인코딩을 엄격하게 역독출한다.
            try(Stream<Path> files=Files.list(output)){
                for(Path artifact:files.toArray(Path[]::new)){
                    String name=artifact.getFileName().toString();
                    if(name.endsWith(".json")||name.endsWith(".html")||name.endsWith(".log"))utf8(artifact);
                    if(name.endsWith(".xlsx"))verifyXlsx(artifact);
                }
            }
            for(String inputEncoding:Arrays.asList("UTF-8","MS949","EUC-KR")){
                Path in=Files.createDirectory(work.resolve("input "+inputEncoding)), out=work.resolve("output "+inputEncoding);
                byte[] data=new String(fixture,StandardCharsets.UTF_8).getBytes(Charset.forName(inputEncoding));
                if(inputEncoding.equals("UTF-8")){byte[] bom=new byte[data.length+3];bom[0]=(byte)0xef;bom[1]=(byte)0xbb;bom[2]=(byte)0xbf;System.arraycopy(data,0,bom,3,data.length);data=bom;}
                Files.write(in.resolve("Api.java"),data);
                Result result=jar(work,jar,"input "+inputEncoding+", UTF-8 console, JSON",3,
                        "--console-encoding","UTF-8","-e",inputEncoding,"-s",in.getFileName().toString(),"-o",out.getFileName().toString(),"-f","json");
                require(result.outText(StandardCharsets.UTF_8).contains("부분 결과 생성")&&utf8(out.resolve("analysis-result.json")).contains("회원 조회"),"source decode "+inputEncoding);
                require(Arrays.equals(data,Files.readAllBytes(in.resolve("Api.java"))),"source preserved "+inputEncoding);
            }
            require(jar(project, jar, "report integrity in Unicode directory", 0, "--console-encoding", "UTF-8", "--verify-report", outputName)
                    .outText(StandardCharsets.UTF_8).contains("보고서 무결성"), "verification text");
            // 런처가 경로 전체를 표현할 수 있는 경우 한글 절대경로도 CLI로 전달한다.
            Charset launcherEncoding = Charset.forName(System.getProperty("sun.jnu.encoding", Charset.defaultCharset().name()));
            if (launcherEncoding.newEncoder().canEncode(expectedPath)) {
                require(jar(work, jar, "absolute Unicode report path", 0, "--console-encoding", "UTF-8", "--verify-report", expectedPath)
                        .outText(StandardCharsets.UTF_8).contains("보고서 무결성"), "absolute path verification text");
            }
            require(Arrays.equals(fixture, Files.readAllBytes(file)), "입력 파일 변경");
            verifyMixedProject(work, jar);
            verifyTargetSyntax(work, jar);
            verifyFatalReportFailure(work, jar);
            System.out.println("Runtime JAR smoke and console bytes: PASS (" + System.getProperty("java.version") + ")");
        } finally {
            try (Stream<Path> walk = Files.walk(work)) { for (Path p : walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.deleteIfExists(p); }
        }
    }
    /** 같은 실행 JAR로 대상 문법의 실제 API, 선언 위치 및 전송 원천을 대조한다. */
    private static void verifyTargetSyntax(Path work,Path jar)throws Exception{
        Path sources=Files.createDirectory(work.resolve("language-levels"));
        Map<String,String> inputs=new LinkedHashMap<>();
        inputs.put("Java8","java.util.function.Supplier<String> f=()->wire; return wire;");
        inputs.put("Java11","var local=wire; return local;");
        inputs.put("Java17","String result=switch(1){case 1 -> creditScore; default -> \"other\";}; return result;");
        inputs.put("Java21","return switch(new Parcel(creditScore)){case Parcel(String item) -> item;};");
        for(Map.Entry<String,String> entry:inputs.entrySet()){
            String label=entry.getKey();
            Path input=Files.createDirectory(sources.resolve(label));
            String source="import org.springframework.web.bind.annotation.*;\n"
                    +"@RestController final class "+label+" {\n"
                    +"  @GetMapping(\"/syntax/"+label.toLowerCase(Locale.ROOT)+"\")\n"
                    +"  String read(@RequestParam(\"creditScore\") String "+(label.equals("Java8")||label.equals("Java11")?"wire":"creditScore")+") {\n"
                    +"    "+entry.getValue()+"\n  }\n"
                    +(label.equals("Java21")?"  record Parcel(String creditScore){}\n":"")+"}\n";
            Files.write(input.resolve(label+".java"),source.getBytes(StandardCharsets.UTF_8));
            if(label.equals("Java21"))Files.write(input.resolve("Bounded.java"),("class Bounded { int n(){ return "
                    +String.join("",Collections.nCopies(700,"("))+"3"
                    +String.join("",Collections.nCopies(700,")"))+"; }}").getBytes(StandardCharsets.UTF_8));
            Path result=work.resolve("syntax-output-"+label);
            jar(work,jar,"target "+label,3,"--console-encoding","UTF-8","-s",work.relativize(input).toString(),
                    "-o",work.relativize(result).toString(),"-f","json");
            String report=utf8(result.resolve("analysis-result.json"));
            String manifest=utf8(result.resolve("manifest.json"));
            require(manifest.matches("(?s).*\\\"apiCount\\\"\\s*:\\s*1\\s*[,}].*")
                    &&report.contains("/syntax/"+label.toLowerCase(Locale.ROOT)),"target "+label+" API identity");
            require(report.contains(label+".java:3")&&report.contains("creditScore"),"target "+label+" original coordinates and binding");
            require(report.matches("(?s).*\\\"RES_CREDIT\\\"\\s*:\\s*\\\"Y\\\".*"),"target "+label+" response origin");
            if(label.equals("Java21")){
                String diagnostics=utf8(result.resolve("diagnostics.json"));
                require(diagnostics.contains("Bounded.java")&&diagnostics.contains("JAVA_PARSE"),"target Java21 budget isolation");
            }
            System.out.println("Runtime target syntax "+label+": PASS");
        }
    }
    /** 산출물 리소스를 손상시킨 시험용 JAR로 실제 Launcher의 오류·정리 계약을 검증한다. */
    private static void verifyFatalReportFailure(Path work, Path jar) throws Exception {
        Path broken = work.resolve("fault-injection.jar");
        String marker = "SYNTHETIC_BROKEN_REPORT_SCHEMA";
        scanJarWithInvalidSchema(jar, broken, marker);
        Result error = jar(work, broken, "injected report schema failure", 4, "--console-encoding", "UTF-8",
                "-s", "mixed-input", "-o", "fatal-report", "-f", "xlsx,json");
        String diagnostic = error.errText(StandardCharsets.UTF_8);
        require(diagnostic.contains("JAA_FATAL") && diagnostic.contains("산출물 생성 및 게시")
                && !diagnostic.contains(marker) && !diagnostic.contains("\tat "), "sanitized fatal report diagnostic");
        try (Stream<Path> files = Files.list(work.resolve("fatal-report"))) {
            require(!files.findAny().isPresent(), "fatal report publishes nothing and cleans staging");
        }
    }
    private static void scanJarWithInvalidSchema(Path jar, Path copy, String marker) throws IOException {
        try (java.util.zip.ZipFile source = new java.util.zip.ZipFile(jar.toFile());
             java.util.zip.ZipOutputStream target = new java.util.zip.ZipOutputStream(Files.newOutputStream(copy))) {
            Enumeration<? extends java.util.zip.ZipEntry> entries = source.entries();
            byte[] buffer = new byte[8192];
            while (entries.hasMoreElements()) {
                java.util.zip.ZipEntry entry = entries.nextElement();
                target.putNextEntry(new java.util.zip.ZipEntry(entry.getName()));
                if (entry.getName().equals("jaa/report-detail-mapping.tsv")) {
                    target.write(("header\n" + marker + "\n").getBytes(StandardCharsets.UTF_8));
                } else try (InputStream in = source.getInputStream(entry)) {
                    int count;
                    while ((count = in.read(buffer)) != -1) target.write(buffer, 0, count);
                }
                target.closeEntry();
            }
        }
    }
    /** 정상 API와 SQL, 미지원 입력이 섞인 프로젝트를 최종 JAR에서 분석한다. */
    private static void verifyMixedProject(Path work, Path jar) throws Exception {
        String marker = "SYNTHETIC_CREDENTIAL_FOR_STABILITY_TEST";
        Map<String,String> inputs = new LinkedHashMap<>();
        inputs.put("pom.xml", "<project><groupId>fixture</groupId><artifactId>root</artifactId><version>1</version>"
                + "<packaging>pom</packaging><modules><module>web</module><module>data</module></modules></project>");
        inputs.put("web/pom.xml", "<project><groupId>fixture</groupId><artifactId>web</artifactId><version>1</version>"
                + "<dependencies><dependency><groupId>fixture</groupId><artifactId>data</artifactId><version>1</version></dependency></dependencies></project>");
        inputs.put("data/pom.xml", "<project><groupId>fixture</groupId><artifactId>data</artifactId><version>1</version></project>");
        inputs.put("data/build.gradle", "dependencies {\n    implementation project(':common')\n}\n");
        inputs.put("web/src/main/java/fixture/MemberApi.java", "package fixture; import org.springframework.web.bind.annotation.*;"
                + "@RestController class MemberApi { MemberService service;"
                + "/** 회원 조회 */ @GetMapping(\"/members/{id}\") MemberResponse read(@PathVariable String id){"
                + "service.read(id); return new MemberResponse(); } }"
                + "class MemberResponse { public Detail detail; static class Detail { public String name; } }");
        inputs.put("web/src/main/java/fixture/MemberService.java", "package fixture; import org.springframework.web.client.RestTemplate;"
                + "class MemberService { MemberRepository repository; RestTemplate http;"
                + "void read(String id){ repository.find(id); http.getForObject(\"https://example.invalid/status\", String.class); } }");
        inputs.put("data/src/main/java/fixture/MemberRepository.java", "package fixture; import org.springframework.jdbc.core.JdbcTemplate;"
                + "public class MemberRepository { JdbcTemplate jdbc; public void find(String id){"
                + "jdbc.queryForList(\"SELECT name FROM member WHERE id = ?\", id); } }");
        inputs.put("data/src/main/java/fixture/Member.java", "package fixture; import javax.persistence.*;"
                + "@Entity @Table(name=\"member\") class Member { @Id String id; String name; }");
        inputs.put("data/src/main/java/fixture/Broken.java", "package fixture; class Broken { void parse( { }");
        inputs.put("data/src/main/java/fixture/Deep.java", "class Deep { int n(){ return "
                + String.join("", Collections.nCopies(300,"(")) + "1"
                + String.join("", Collections.nCopies(300,")")) + "; } }");
        inputs.put("data/src/main/resources/schema.sql", "CREATE TABLE member (id VARCHAR(32), name VARCHAR(80));");
        inputs.put("data/src/main/resources/MemberMapper.xml", "<mapper namespace=\"fixture.MemberMapper\">"
                + "<select id=\"find\">SELECT name FROM member WHERE id = #{id}</select></mapper>");
        inputs.put("data/src/main/resources/CycleMapper.xml", "<mapper namespace=\"fixture.CycleMapper\">"
                + "<sql id=\"one\"><include refid=\"one\"/></sql><select id=\"cycle\">SELECT <include refid=\"one\"/></select></mapper>");
        inputs.put("data/src/main/resources/mybatis-config.xml", "<configuration><environments default=\"primary\">"
                + "<environment id=\"primary\"><transactionManager type=\"JDBC\"/><dataSource type=\"POOLED\"/></environment>"
                + "<environment id=\"replica\"><transactionManager type=\"JDBC\"/><dataSource type=\"POOLED\"/></environment>"
                + "</environments><mappers><mapper resource=\"MemberMapper.xml\"/></mappers></configuration>");
        inputs.put("web/src/main/resources/application.yml", "spring:\n  profiles:\n    active: [local, dev]\n  datasource:\n"
                + "    password: " + marker + "\nserver:\n  port: [8080, 9090]\noptions:\n  mixed: [alpha, 2, null, ~]\n");
        inputs.put("web/src/main/resources/application-local.yml", "server:\n  port: 8080\n  servlet:\n    context-path: /app\n");
        inputs.put("web/src/main/resources/application-dev.yml", "server:\n  port:\n    alternative: 8080\n");
        inputs.put("web/src/main/resources/application.properties", "debug=false\n");
        inputs.put("web/src/main/resources/openapi.json", "{\"openapi\":\"3.0.3\",\"paths\":{"
                + "\"/members/{id}\":{\"get\":{\"parameters\":[{\"name\":\"id\",\"in\":\"path\",\"required\":true,"
                + "\"schema\":{\"type\":\"string\"}}],\"responses\":{\"200\":{\"description\":\"ok\"}}}}}}");
        Path input = work.resolve("mixed-input"), output = work.resolve("mixed-reports");
        for (Map.Entry<String,String> entry : inputs.entrySet()) {
            Path path = input.resolve(entry.getKey());
            Files.createDirectories(path.getParent());
            Files.write(path, entry.getValue().getBytes(StandardCharsets.UTF_8));
        }
        Result result = jar(work, jar, "mixed project with malformed Java, YAML lists, SQL and schemas", 3,
                "--console-encoding", "UTF-8", "-s", input.getFileName().toString(), "-o", output.getFileName().toString(),
                "-b", "http://localhost:8080", "-f", "xlsx,json,postman,openapi,html");
        require(!result.outText(StandardCharsets.UTF_8).contains(marker) && result.err.length == 0, "safe mixed CLI output");
        String facts = utf8(output.resolve("analysis-result.json"));
        require(facts.contains("/members/{id}") && facts.contains("MemberMapper.xml") && facts.contains("SELECT name FROM member")
                && facts.contains("server.port=8080") && facts.contains("server.port=미확정"), "normal mixed API, SQL and config evidence retained");
        String diagnostics = utf8(output.resolve("diagnostics.json"));
        require(diagnostics.contains("JAVA_PARSE") && diagnostics.contains("Broken.java") && diagnostics.contains("Deep.java"),
                "malformed and depth-limited Java remain partial");
        for (String name : Arrays.asList("analysis-result.json", "index.html", "postman_collection.json", "openapi.json",
                "analysis.log", "diagnostics.json", "manifest.json")) {
            String text = utf8(output.resolve(name));
            require(!text.isEmpty() && !text.contains(marker), "safe mixed artifact " + name);
        }
        for (String name : Collections.singletonList("01-API-Analysis.xlsx")) {
            Path xlsx = output.resolve(name);
            verifyXlsx(xlsx);
            try (java.util.zip.ZipFile archive = new java.util.zip.ZipFile(xlsx.toFile())) {
                Enumeration<? extends java.util.zip.ZipEntry> entries = archive.entries();
                while (entries.hasMoreElements()) {
                    try (InputStream stream = archive.getInputStream(entries.nextElement());
                         Scanner xml = new Scanner(stream, "UTF-8").useDelimiter("\\A")) {
                        require(!xml.hasNext() || !xml.next().contains(marker), "safe mixed XLSX entry");
                    }
                }
            }
        }
        require(Files.notExists(output.resolve(".jaa-staging")), "staging cleaned after partial publication");
        jar(work, jar, "mixed report integrity", 0, "--console-encoding", "UTF-8", "--verify-report", output.getFileName().toString());
        for (Map.Entry<String,String> entry : inputs.entrySet()) {
            require(utf8(input.resolve(entry.getKey())).equals(entry.getValue()), "mixed source preserved");
        }
        System.out.println("Mixed project report, redaction and integrity: PASS");
    }
    private static void verifyXlsx(Path file)throws Exception{
        boolean korean=false;
        try(java.util.zip.ZipFile zip=new java.util.zip.ZipFile(file.toFile())){
            Enumeration<? extends java.util.zip.ZipEntry> entries=zip.entries();
            while(entries.hasMoreElements()){
                java.util.zip.ZipEntry entry=entries.nextElement();if(!entry.getName().endsWith(".xml")&&!entry.getName().endsWith(".rels"))continue;
                try(InputStream in=zip.getInputStream(entry); ByteArrayOutputStream bytes=new ByteArrayOutputStream()){
                    byte[] buffer=new byte[4096];int n;while((n=in.read(buffer))!=-1)bytes.write(buffer,0,n);
                    String xml=StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(bytes.toByteArray())).toString();
                    if(entry.getName().startsWith("xl/worksheets/")&&xml.contains("회원 조회"))korean=true;
                }
            }
        }
        require(korean,"XLSX Korean text and UTF-8 XML "+file.getFileName());
    }
    private static void require(boolean result, String label) { if (!result) throw new AssertionError(label); }
    private static String utf8(Path p) throws Exception { return StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(Files.readAllBytes(p))).toString(); }
    private static boolean contains(byte[] bytes, byte[] pattern) {
        outer: for (int i=0;i<=bytes.length-pattern.length;i++) { for (int j=0;j<pattern.length;j++) if (bytes[i+j]!=pattern[j]) continue outer; return true; } return false;
    }
    private static Charset detect(byte[] bytes, String sample) {
        for (Charset c : Arrays.asList(StandardCharsets.UTF_8, Charset.forName("MS949"), Charset.forName("EUC-KR"), Charset.defaultCharset()))
            if(c.newEncoder().canEncode(sample) && contains(bytes,sample.getBytes(c))) return c;
        // JVM 자체가 한글을 표현하지 못하면 제품의 AUTO 정책은 UTF-8로 보존해야 한다.
        return StandardCharsets.UTF_8;
    }
    private static final class Result {
        final byte[] out, err;
        Result(byte[] out, byte[] err) { this.out=out; this.err=err; }
        String outText(Charset c) throws Exception { return c.newDecoder().decode(ByteBuffer.wrap(out)).toString(); }
        String errText(Charset c) throws Exception { return c.newDecoder().decode(ByteBuffer.wrap(err)).toString(); }
    }
    private static List<String> command(String... args) {
        List<String> command=new ArrayList<String>();
        command.add(Paths.get(System.getProperty("java.home"), "bin", File.separatorChar=='\\' ? "java.exe" : "java").toString());
        command.addAll(Arrays.asList(args)); return command;
    }
    private static ProcessBuilder jarProcess(Path directory, Path jar, String... args) {
        List<String> arguments = new ArrayList<>(Arrays.asList("-jar", directory.relativize(jar).toString()));
        arguments.addAll(Arrays.asList(args));
        return new ProcessBuilder(command(arguments.toArray(new String[0]))).directory(directory.toFile());
    }
    private static Result jar(Path directory, Path jar, String scenario, int expected, String... args) throws Exception {
        Charset console = null;
        if (args.length >= 2 && "--console-encoding".equals(args[0]) && Charset.isSupported(args[1])) {
            console = Charset.forName(args[1]);
        }
        return run(directory, jarProcess(directory, jar, args), scenario, expected, console);
    }
    private static Result run(Path directory, ProcessBuilder builder, String scenario, int expected, Charset console) throws Exception {
        Path out = directory.resolve("stdout.bin"), err = directory.resolve("stderr.bin");
        Process p = builder.redirectOutput(out.toFile()).redirectError(err.toFile()).start();
        try {
            p.getOutputStream().close();
            boolean finished = p.waitFor(120, TimeUnit.SECONDS);
            if (!finished) stop(p);
            if (!finished || p.exitValue() != expected) {
                throw failure(scenario, expected, finished ? String.valueOf(p.exitValue()) : "timeout",
                        preview(out), preview(err), console, directory);
            }
            return new Result(Files.readAllBytes(out), Files.readAllBytes(err));
        } finally { stop(p); }
    }
    private static Result pipe(Path work, Path jar) throws Exception {
        Path stderr = work.resolve("stderr.bin");
        Process p = jarProcess(work, jar, "--console-encoding", "UTF-8", "--help").redirectError(stderr.toFile()).start();
        FutureTask<byte[]> capture=new FutureTask<>(()->{
            try(InputStream in=p.getInputStream();ByteArrayOutputStream bytes=new ByteArrayOutputStream()){
                byte[] buf=new byte[4096];int n;while((n=in.read(buf))!=-1){if(bytes.size()+n>65536)throw new IOException("help output too large");bytes.write(buf,0,n);}return bytes.toByteArray();
            }});
        Thread thread=new Thread(capture,"jaa-smoke-pipe");thread.setDaemon(true);thread.start();
        try {
            p.getOutputStream().close();
            boolean finished = p.waitFor(120, TimeUnit.SECONDS);
            if (!finished) stop(p);
            byte[] stdout = capture.get(10, TimeUnit.SECONDS);
            if (!finished || p.exitValue() != 0) {
                throw failure("piped help UTF-8", 0, finished ? String.valueOf(p.exitValue()) : "timeout",
                        stdout, preview(stderr), StandardCharsets.UTF_8, work);
            }
            return new Result(stdout, Files.readAllBytes(stderr));
        } finally { stop(p); }
    }
    private static void stop(Process process) throws IOException, InterruptedException {
        if (process.isAlive() && !process.destroyForcibly().waitFor(10, TimeUnit.SECONDS)) {
            throw new IOException("Runtime smoke child did not terminate");
        }
    }
    private static byte[] preview(Path file) throws IOException {
        try (InputStream in = Files.newInputStream(file); ByteArrayOutputStream bytes = new ByteArrayOutputStream()) {
            byte[] buffer = new byte[4096];
            int count;
            while (bytes.size() < buffer.length && (count = in.read(buffer, 0, buffer.length - bytes.size())) != -1) {
                bytes.write(buffer, 0, count);
            }
            return bytes.toByteArray();
        }
    }
    private static AssertionError failure(String scenario, int expected, String actual,
                                          byte[] stdout, byte[] stderr, Charset console, Path directory) throws IOException {
        return new AssertionError("Runtime smoke [" + scenario + "] Java " + System.getProperty("java.version")
                + " (expected=" + expected + ", actual=" + actual + ")"
                + "\nstdout: " + safePreview(stdout, console, directory)
                + "\nstderr: " + safePreview(stderr, console, directory));
    }
    private static String safePreview(byte[] bytes, Charset console, Path directory) throws IOException {
        if (bytes.length == 0) return "<empty>";
        int length = Math.min(4096, bytes.length);
        Charset charset = console == null ? detect(bytes, "입력/옵션/출력 경로") : console;
        String message = new String(bytes, 0, length, charset);
        // 합성 입력의 진단만 표시한다. JVM 환경 옵션과 로컬 작업 경로는 로그로 옮기지 않는다.
        message = message.replaceAll("(?mi)^(?:NOTE: )?Picked up [^\\r\\n]*", "<JVM environment options redacted>");
        for (String path : Arrays.asList(directory.toString(), directory.toRealPath().toString(),
                System.getProperty("user.dir"), System.getProperty("java.io.tmpdir"),
                System.getProperty("java.home"), System.getProperty("user.home"))) {
            if (path != null && !path.isEmpty()) message = message.replace(path, "<local path>");
        }
        message = message.replaceAll("[\\p{Cntrl}&&[^\\r\\n\\t]]", "?");
        return message.trim() + (length == 4096 ? "\n<preview limited to 4096 bytes>" : "");
    }
}
