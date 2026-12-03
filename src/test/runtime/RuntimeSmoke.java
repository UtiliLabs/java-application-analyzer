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
        Path jar = Paths.get(args.length == 0 ? "build/libs/java-application-analyzer-0.1.0.jar" : args[0]).toAbsolutePath();
        Path work = Files.createTempDirectory("jaa-runtime-");
        try {
            Path source = Files.createDirectory(work.resolve("입력 source & (한글)"));
            Path output = work.resolve("출력 result");
            byte[] fixture = ("import org.springframework.web.bind.annotation.*; @RestController class Api { /** 회원 조회 */ @GetMapping(\"/members/{id}\") String get(@PathVariable String id){return id;} }").getBytes(StandardCharsets.UTF_8);
            Path file = source.resolve("Api.java"); Files.write(file, fixture);
            Result version = jar(work, jar, 0, "--console-encoding", "UTF-8", "--version");
            require(version.outText(StandardCharsets.UTF_8).contains("JAA 0.1.0"), "version text");
            for (String name : Arrays.asList("UTF-8", "MS949", "EUC-KR")) {
                Charset cs = Charset.forName(name);
                Result help = jar(work, jar, 0, "--console-encoding", name, "--help");
                require(help.outText(cs).contains("사용법: java -jar jaa.jar") && help.err.length == 0, "stdout " + name);
                require(contains(help.out, "사용법: java".getBytes(cs)), "stdout bytes " + name);
                Result error = jar(work, jar, 2, "--console-encoding", name, "--source", "nonexistent-jaatest-directory");
                require(error.errText(cs).contains("JAA_INPUT:") && error.errText(cs).contains("입력/옵션/출력 경로"), "stderr " + name);
                require(contains(error.err, "입력/옵션/출력 경로".getBytes(cs)), "stderr bytes " + name);
            }
            Result probe = run(work, 0, "-cp", System.getProperty("java.class.path"), "RuntimeSmoke", "--probe-console");
            Result automatic = jar(work, jar, 0, "--help");
            require(contains(automatic.out, "사용법: ".getBytes(detect(probe.out, "사용법: Java"))), "AUTO redirected stdout");
            Result autoError = jar(work, jar, 2, "--source", "nonexistent-jaatest-directory");
            require(contains(autoError.err, "입력/옵션/출력 경로".getBytes(detect(probe.err, "입력/옵션/출력 경로"))), "AUTO redirected stderr");
            Result pipe = pipe(jar, "--console-encoding", "UTF-8", "--help");
            require(pipe.outText(StandardCharsets.UTF_8).contains("사용법: java -jar"), "pipe stdout");
            require(jar(work, jar, 2, "--console-encoding", "invalid", "--help").err.length > 0, "invalid encoding");
            require(jar(work, jar, 2, "--console-encoding", "UTF-8", "--console-encoding", "MS949", "--help").err.length > 0, "duplicate encoding");
            Result analysis = jar(work, jar, 3, "--console-encoding", "MS949", "-e", "UTF-8", "-s", source.toString(), "-o", output.toString(), "-b", "http://localhost:8080", "-f", "xlsx,json,postman,openapi,html");
            require(analysis.outText(Charset.forName("MS949")).contains("출력 result"), "Korean path output in explicit encoding");
            String manifest = utf8(output.resolve("manifest.json"));
            require(manifest.matches("(?s).*\\\"apiCount\\\"\\s*:\\s*1\\s*[,}].*") && manifest.matches("(?s).*\\\"status\\\"\\s*:\\s*\\\"PARTIAL\\\".*"), "Runtime contract");
            require(utf8(output.resolve("analysis-result.json")).contains("/members/{id}")&&utf8(output.resolve("analysis-result.json")).contains("회원 조회"), "report UTF-8 independent of console");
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
                Result result=jar(work,jar,3,"--console-encoding","UTF-8","-e",inputEncoding,"-s",in.toString(),"-o",out.toString(),"-f","json");
                require(result.outText(StandardCharsets.UTF_8).contains("부분 결과 생성")&&utf8(out.resolve("analysis-result.json")).contains("회원 조회"),"source decode "+inputEncoding);
                require(Arrays.equals(data,Files.readAllBytes(in.resolve("Api.java"))),"source preserved "+inputEncoding);
            }
            require(jar(work, jar, 0, "--console-encoding", "UTF-8", "--verify-report", output.toString()).outText(StandardCharsets.UTF_8).contains("보고서 무결성"), "verification text");
            require(Arrays.equals(fixture, Files.readAllBytes(file)), "입력 파일 변경");
            System.out.println("Runtime JAR smoke and console bytes: PASS (" + System.getProperty("java.version") + ")");
        } finally {
            try (Stream<Path> walk = Files.walk(work)) { for (Path p : walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.deleteIfExists(p); }
        }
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
    private static String[] jarArgs(Path jar, String... args) {
        List<String> list=new ArrayList<String>(Arrays.asList("-jar",jar.toString())); list.addAll(Arrays.asList(args)); return list.toArray(new String[0]);
    }
    private static Result jar(Path work, Path jar, int expected, String... args) throws Exception { return run(work,expected,jarArgs(jar,args)); }
    private static Result run(Path work,int expected,String... args) throws Exception {
        Path out=work.resolve("stdout.bin"), err=work.resolve("stderr.bin");
        Process p=new ProcessBuilder(command(args)).redirectOutput(out.toFile()).redirectError(err.toFile()).start();
        try {
            if (!p.waitFor(120, TimeUnit.SECONDS) || p.exitValue()!=expected) throw new AssertionError("JAR exit mismatch: "+Arrays.toString(args));
            return new Result(Files.readAllBytes(out),Files.readAllBytes(err));
        } finally { if(p.isAlive())p.destroyForcibly(); }
    }
    private static Result pipe(Path jar,String... args) throws Exception {
        Process p=new ProcessBuilder(command(jarArgs(jar,args))).redirectErrorStream(true).start();
        FutureTask<byte[]> capture=new FutureTask<>(()->{
            try(InputStream in=p.getInputStream();ByteArrayOutputStream bytes=new ByteArrayOutputStream()){
                byte[] buf=new byte[4096];int n;while((n=in.read(buf))!=-1){if(bytes.size()+n>65536)throw new IOException("help output too large");bytes.write(buf,0,n);}return bytes.toByteArray();
            }});
        Thread thread=new Thread(capture,"jaa-smoke-pipe");thread.setDaemon(true);thread.start();
        try{require(p.waitFor(120, TimeUnit.SECONDS)&&p.exitValue()==0,"pipe exit");return new Result(capture.get(10,TimeUnit.SECONDS),new byte[0]);}
        finally{if(p.isAlive())p.destroyForcibly();}
    }
}
