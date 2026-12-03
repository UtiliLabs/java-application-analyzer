package io.javaapplicationanalyzer;

import io.javaapplicationanalyzer.analysis.*;
import io.javaapplicationanalyzer.cli.JaaCli;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.model.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

/** 공식 Mapper XML의 정상 지원과 경로 변경·외부 엔티티 차단을 독립적으로 검증한다. */
public final class SourceSafetyTest {
    private static int checks;
    private static void check(boolean condition, String label) { if (!condition) throw new AssertionError(label); checks++; }
    private static void write(Path path, String text) throws IOException { Files.write(path, text.getBytes(StandardCharsets.UTF_8)); }
    private static final String DTD = "<!DOCTYPE mapper PUBLIC '-//mybatis.org//DTD Mapper 3.0//EN'\n 'https://mybatis.org/dtd/mybatis-3-mapper.dtd'>";
    private static final String BODY = "<mapper namespace=\"test.Mapper\">\n<select id=\"find\">SELECT ID FROM T</select>\n</mapper>";
    /** 실제 파일 읽기, 두 XML 분석기, CLI를 사용하여 회귀를 검증한다. */
    public static void main(String[] args) throws Exception {
        Path root = Files.createTempDirectory("jaa-source-safety").toRealPath();
        Path outside = Files.createTempDirectory("jaa-outside").toRealPath();
        try {
            String prefix = "\uFEFF<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!-- 한글 주석 -->\n";
            write(root.resolve("official.xml"), prefix + DTD + "\n" + BODY);
            write(root.resolve("plain.xml"), BODY);
            write(root.resolve("bad-url.xml"), DTD.replace("mybatis.org/dtd", "example.invalid/dtd") + BODY);
            write(root.resolve("subset.xml"), DTD.substring(0, DTD.length()-1) + " [<!ENTITY test SYSTEM 'file:///not-allowed'>]>" + BODY);
            write(root.resolve("system.xml"), "<!DOCTYPE mapper SYSTEM 'file:///not-allowed'>" + BODY);
            write(root.resolve("comment.xml"), "<!-- " + DTD + " -->\n" + BODY);
            write(root.resolve("duplicate.xml"), DTD + DTD + BODY);
            write(root.resolve("entity.xml"), DTD + BODY.replace("SELECT ID FROM T", "&unknown;"));
            write(root.resolve("long.xml"), String.join("", Collections.nCopies(120000, " ")) + DTD + BODY);
            Inventory inv = new SourceScanner().scan(root);
            AnalysisResult declarations = new AnalysisEngine().analyze(inv);
            check(declarations.declarations.stream().anyMatch(d -> d.path.equals("official.xml") && d.line == 6), "official DTD and correct line");
            check(declarations.declarations.stream().anyMatch(d -> d.path.equals("plain.xml")), "plain XML");
            check(declarations.declarations.stream().anyMatch(d -> d.path.equals("comment.xml")), "comment not treated as real DTD");
            check(declarations.declarations.stream().anyMatch(d -> d.path.equals("long.xml")), "long prolog no stack exhaustion");
            for (String rejected : Arrays.asList("bad-url.xml", "subset.xml", "system.xml", "duplicate.xml", "entity.xml")) {
                check(declarations.declarations.stream().noneMatch(d -> d.path.equals(rejected)), "reject " + rejected);
                check(declarations.diagnostics.stream().anyMatch(d -> d.path.equals(rejected) && d.code.equals("XML_PARTIAL")), "diagnostic " + rejected);
            }
            List<Diagnostic> diagnostics = new ArrayList<>();
            List<JavaSourceAnalyzer.Row> sql = new SqlSourceAnalyzer().analyze(inv, diagnostics);
            check(sql.stream().filter(r -> r.get("EVIDENCE").startsWith("official.xml")).count() == 1, "SQL accepts same official DTD");
            check(sql.stream().noneMatch(r -> r.get("EVIDENCE").startsWith("subset.xml")), "SQL rejects internal subset");
            check(sql.size() == 4, "both XML parsers accept same files");
            // 설정 상한보다 큰 실제 입력도 선언 분석에서 거부되어야 한다.
            List<AnalysisResult.Declaration> bounded = new ArrayList<>();
            List<Diagnostic> limited = new ArrayList<>();
            new XmlDeclarationAnalyzer(16).analyze(inv.files.stream().filter(f -> f.relativePath.equals("official.xml")).findFirst().get(), bounded, limited);
            check(bounded.isEmpty() && limited.size() == 1, "actual XML read bound");
            // 탐색 이후 상위 경로가 링크로 바뀌면 외부 파일을 읽지 않는다.
            Path dir = Files.createDirectory(root.resolve("sub"));
            write(dir.resolve("source.java"), "class A {}");
            write(outside.resolve("source.java"), "class OUTSIDE {}");
            SourceFile file = new SourceScanner().scan(root).files.stream().filter(f -> f.relativePath.equals("sub/source.java")).findFirst().get();
            try (InputStream in = file.open()) { check(in.read() == 'c', "normal readonly file"); }
            Files.move(dir, root.resolve("original"));
            try {
                Files.createSymbolicLink(dir, outside);
                boolean rejected = false;
                try { file.open().close(); } catch (IOException expected) { rejected = true; }
                check(rejected, "parent symlink substituted after scan");
            } catch (UnsupportedOperationException | FileSystemException unsupported) {
                System.out.println("SKIP symlink creation unavailable; not a PASS");
            }
            Path changed = root.resolve("changed.java");
            write(changed, "class Before {}");
            SourceFile old = new SourceScanner().scan(root).files.stream().filter(f -> f.relativePath.equals("changed.java")).findFirst().get();
            write(changed, "class AfterLonger {}");
            boolean changedRejected = false;
            try { old.open().close(); } catch(IOException expected) { changedRejected = true; }
            check(changedRejected, "change between scan and open rejected");
            SourceFile current = new SourceScanner().scan(root).files.stream().filter(f -> f.relativePath.equals("changed.java")).findFirst().get();
            changedRejected = false;
            try (InputStream in = current.open()) { in.read(); write(changed, "class A {}"); } catch(IOException expected) { changedRejected = true; }
            check(changedRejected, "change during read rejected on close");
            Path growth=root.resolve("growth.java");write(growth,"class G {}");
            SourceFile growthSource=new SourceScanner().scan(root).files.stream().filter(f -> f.relativePath.equals("growth.java")).findFirst().get();
            boolean growthRejected=false;try(InputStream in=growthSource.open()){
                Files.write(growth,"class H {}".getBytes(StandardCharsets.UTF_8),StandardOpenOption.APPEND);
                ByteArrayOutputStream read=new ByteArrayOutputStream();byte[] block=new byte[32];int n;while((n=in.read(block))!=-1)read.write(block,0,n);
            }catch(IOException expected){growthRejected=true;}
            check(growthRejected,"file growth rejected by shared reader");

            Path cancelledOutput = outside.resolve("cancelled");
            Thread.currentThread().interrupt();
            try {
                int cancelled = JaaCli.run(new String[]{"-s",root.toString(),"-o",cancelledOutput.toString()},new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()));
                check(cancelled == 130 && Thread.currentThread().isInterrupted() && !Files.exists(cancelledOutput), "cancel before scanning without publishing");
            } finally { Thread.interrupted(); }
            Map<String,String> options=new HashMap<>();options.put("--encoding","AUTO");io.javaapplicationanalyzer.config.Settings auto=io.javaapplicationanalyzer.config.Settings.load(root,options);
            String korean="한글 업무";check(auto.decode(korean.getBytes(StandardCharsets.UTF_8),"utf.java").equals(korean),"AUTO UTF8 exact");
            check(auto.decode(korean.getBytes(java.nio.charset.Charset.forName("MS949")),"legacy.java").equals(korean),"AUTO Korean legacy exact");
            check(auto.decode(("\uFEFF"+korean).getBytes(StandardCharsets.UTF_8),"bom.java").equals(korean),"AUTO BOM exact");
            boolean badBom=false;try{auto.decode(new byte[]{(byte)0xef,(byte)0xbb,(byte)0xbf,(byte)0xff},"bad.java");}catch(IOException expected){badBom=true;}check(badBom,"AUTO damaged BOM rejects fallback");
            check(auto.encodingDecisions().size()==4&&auto.encodingDecisions().get("bad.java").contains("손상"),"encoding evidence");
            check(auto.fingerprint().matches("[0-9a-f]{64}")&&!auto.fingerprint().equals(io.javaapplicationanalyzer.config.Settings.defaults().fingerprint())&&auto.fingerprint().equals(io.javaapplicationanalyzer.config.Settings.load(root,options).fingerprint()),"effective settings deterministic hash");
            StringWriter output = new StringWriter();
            int status = JaaCli.run(new String[]{"--source",root.toString(),"--dry-run"}, new PrintWriter(output,true), new PrintWriter(new StringWriter(),true));
            check((status == 0 || status == 3) && output.toString().contains("[진행 1/1 · 100%"), "dry-run phase progress");
            output = new StringWriter();
            status = JaaCli.run(new String[]{"--source",root.toString(),"--output",outside.resolve("reports").toString(),"--format","json"},new PrintWriter(output,true),new PrintWriter(new StringWriter(),true));
            check(status == 3 && output.toString().contains("[진행 7/7 · 100%") && output.toString().contains("부분 분석"), "execution progress is distinct from analysis completeness");
            String log=output.toString();
            check(log.matches("(?s).*\\[진행 0/7 · 0% · [0-9]+ms\\] 파일 탐색 / 처리 중.*"
                    + "\\[진행 2/7 · 28% · [0-9]+ms\\] Java 구문·API 분석 / 처리 중.*"
                    + "\\[진행 3/7 · 42% · [0-9]+ms\\] Java 구문·API 분석 / 파싱 [0-9]+ / 실패 [0-9]+.*"
                    + "\\[진행 6/7 · 85% · [0-9]+ms\\] 산출물 생성 및 게시 / 처리 중.*"
                    + "\\[진행 7/7 · 100% · [0-9]+ms\\] 산출물 생성 및 게시.*"), "execution shows active stages and elapsed time before publication");
            io.javaapplicationanalyzer.config.RelativeGlob glob=new io.javaapplicationanalyzer.config.RelativeGlob("**/generated/**");
            check(glob.matches("generated/Api.java")&&glob.matches("module/generated/Api.java"),"globstar includes root and nested");
            check(!glob.matches("module/Generated/Api.java")&&!glob.matches("module/not-generated/Api.java"),"portable exact path case and boundary");
            check(new io.javaapplicationanalyzer.config.RelativeGlob("src/*/A?.java").matches("src/main/A1.java")&&!new io.javaapplicationanalyzer.config.RelativeGlob("src/*/A?.java").matches("src/main/nested/A1.java"),"single wildcard cannot cross directory");
            check(new io.javaapplicationanalyzer.config.RelativeGlob("**/{Api,Dto}[0-9].java").matches("Dto1.java")&&!new io.javaapplicationanalyzer.config.RelativeGlob("**/{Api,Dto}[0-9].java").matches("DtoX.java"),"glob alternatives and range");
            check(io.javaapplicationanalyzer.model.AnalysisOutcome.resolve(Collections.emptyList(),false,false).exitCode==0,"complete outcome");
            check(io.javaapplicationanalyzer.model.AnalysisOutcome.resolve(Collections.emptyList(),false,true).exitCode==5,"policy failure outcome");
            check(io.javaapplicationanalyzer.model.AnalysisOutcome.resolve(Collections.emptyList(),true,true).exitCode==3,"partial precedes policy failure");
            check(output.toString().contains("종료 코드 3"),"actual incomplete analysis remains partial");
            System.out.println("Source safety checks: " + checks + " passed");
        } finally { delete(root); delete(outside); }
    }
    /** 테스트가 생성한 경로만 정리하고 링크는 따라가지 않는다. */
    private static void delete(Path root) throws IOException { try (java.util.stream.Stream<Path> walk = Files.walk(root)) { for (Path p : walk.sorted(Comparator.reverseOrder()).toArray(Path[]::new)) Files.deleteIfExists(p); } }
}
