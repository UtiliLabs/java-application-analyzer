package io.javaapplicationanalyzer.report;

import java.io.IOException;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.CancellationException;
import java.nio.charset.StandardCharsets;
import io.javaapplicationanalyzer.cli.JaaCli;
import io.javaapplicationanalyzer.analysis.AnalysisPipeline;
import io.javaapplicationanalyzer.analysis.AnalysisSnapshot;
import io.javaapplicationanalyzer.discovery.SourceScanner;
import io.javaapplicationanalyzer.config.Settings;
import java.io.PrintWriter;
import java.io.StringWriter;

/** Deterministic exporter failure, cleanup, conflict, and manifest validation. */
public final class OutputBatchTest {
    private static int checks;
    private static void check(boolean ok,String message){if(!ok)throw new AssertionError(message);checks++;}
    private static void write(Path p,String text)throws IOException{Files.write(p,text.getBytes(StandardCharsets.UTF_8),StandardOpenOption.CREATE_NEW);}
    private static int verify(Path dir){return JaaCli.run(new String[]{"--verify-report",dir.toString()},new PrintWriter(new StringWriter()),new PrintWriter(new StringWriter()));}
    public static void main(String[] args)throws Exception{
        Path suppliedRoot=Files.createTempDirectory("jaa-export-test");
        Path root=suppliedRoot.toRealPath();
        try{
            Path dir=Files.createDirectory(root.resolve("result"));OutputBatch batch=new OutputBatch(dir);
            check(batch.write("analysis.log",w->write(w.resolve("analysis.log"),"ok")),"first success");
            check(!batch.write("01-API-Analysis.xlsx",w->{write(w.resolve("01-API-Analysis.xlsx"),"partial");write(w.resolve("01-API-Analysis-part002.xlsx"),"partial");throw new IOException("test failure");}),"multipart failure");
            check(!Files.exists(dir.resolve("01-API-Analysis.xlsx"))&&!Files.exists(dir.resolve("01-API-Analysis-part002.xlsx")),"failed group discarded");
            check(batch.write("diagnostics.json",w->write(w.resolve("diagnostics.json"),"[]")),"later success");
            check(batch.written.size()==2&&batch.failed.equals(Collections.singleton("01-API-Analysis.xlsx")),"accurate ledger");
            try{batch.write("analysis.log",w->write(w.resolve("analysis.log"),"overwrite"));throw new AssertionError("collision accepted");}catch(FileAlreadyExistsException expected){checks++;}
            check(new String(Files.readAllBytes(dir.resolve("analysis.log")),StandardCharsets.UTF_8).equals("ok"),"existing preserved");
            try{batch.write("cancel.json",w->{write(w.resolve("cancel.json"),"partial");Thread.currentThread().interrupt();});throw new AssertionError("cancel accepted");}catch(CancellationException expected){checks++;}finally{Thread.interrupted();}
            check(!Files.exists(dir.resolve("cancel.json"))&&!batch.failed.contains("cancel.json"),"cancel not an exporter failure");
            try(java.util.stream.Stream<Path> paths=Files.list(dir)){check(paths.count()==2,"no temporary files");}
            Path source=Files.createDirectory(root.resolve("source"));
            // CI의 Windows TEMP는 8.3 별칭일 수 있다. 검증이 디렉터리 생성보다 먼저 수행되어야 한다.
            Path nestedOutput=suppliedRoot.resolve("source").resolve("nested").resolve("report");
            try {
                OutputDirectory.prepare(source,nestedOutput);
                throw new AssertionError("output allowed inside analysis input");
            } catch (IllegalArgumentException expected) {
                check(Files.notExists(source.resolve("nested")), "overlapping output left input unchanged");
            }
            Path cancelled=root.resolve("cancelled");
            try(OutputDirectory.Transaction transaction=OutputDirectory.begin(source,cancelled)){
                Path workspace=transaction.workspace();
                write(workspace.resolve(".jaa-xlsx-sample.tmp"),"partial");
                write(transaction.stage().resolve("analysis-result.json"),"partial");
                write(transaction.target().resolve("unrelated.txt"),"user file");
                Thread.currentThread().interrupt();
                transaction.commit();
                throw new AssertionError("cancelled transaction published");
            }catch(CancellationException expected){checks++;}finally{Thread.interrupted();}
            check(!Files.exists(cancelled.resolve(".jaa-staging"))&&!Files.exists(cancelled.resolve("manifest.json")),"cancelled transaction owns nested cleanup");
            check("user file".equals(new String(Files.readAllBytes(cancelled.resolve("unrelated.txt")),StandardCharsets.UTF_8)),"transaction did not remove unrelated file");
            Path fatalOutput=root.resolve("fatal-output");
            RuntimeException fatal=new IllegalArgumentException("synthetic exporter failure");
            try (OutputDirectory.Transaction transaction=OutputDirectory.begin(source,fatalOutput)) {
                OutputBatch fatalBatch=new OutputBatch(transaction.stage(),transaction);
                check(fatalBatch.write("diagnostics.json",w->write(w.resolve("diagnostics.json"),"[]")),"earlier staged output prepared");
                fatalBatch.write("analysis-result.json",w->{
                    write(w.resolve("analysis-result.json"),"partial");
                    throw fatal;
                });
                throw new AssertionError("fatal exporter was treated as partial success");
            }catch(IllegalArgumentException actual){check(actual==fatal,"original exporter error preserved");}
            check(!Files.exists(fatalOutput.resolve(".jaa-staging"))&&!Files.exists(fatalOutput.resolve("manifest.json"))
                    &&!Files.exists(fatalOutput.resolve("diagnostics.json")),"fatal exporter does not publish any staged results");
            Path cleanupOutput=root.resolve("cleanup-output");
            try (OutputDirectory.Transaction transaction=OutputDirectory.begin(source,cleanupOutput)) {
                new OutputBatch(transaction.stage(),transaction).write("analysis-result.json",w->{
                    Files.createDirectory(w.resolve("unexpected-subdirectory"));
                    throw fatal;
                });
                throw new AssertionError("failed cleanup was hidden");
            }catch(IllegalArgumentException actual){
                check(actual==fatal&&Arrays.stream(actual.getSuppressed()).anyMatch(OutputDirectory.CleanupFailure.class::isInstance),
                        "cleanup failure is attached to the original error");
            }
            check(!Files.exists(cleanupOutput.resolve("manifest.json")),"cleanup failure cannot publish a manifest");
            ReportLanguage ko=ReportLanguage.of("ko");
            String under=String.join("",Collections.nCopies(32767,"가"));
            String beyond=under+"나";
            check(ApiOverview.shorten(under,"API-001","request",ko).equals(under),"Excel storage limit retains exact text");
            check(ApiOverview.shorten(beyond,"API-001","request",ko).contains("analysis-result.json / API-001 / request"),
                    "oversized key is not cut into a fictitious wire field");
            String many=String.join("\n",Collections.nCopies(255,"query.known"));
            String shortCell=ApiOverview.shorten(many,"API-001","request",ko);
            check(shortCell.chars().filter(c->c=='\n').count()<=253&&shortCell.startsWith("query.known\n"),"safe item boundary and line cap");
            List<XlsxWriter.Column> apiColumns=Arrays.asList(new XlsxWriter.Column("API ID",12,0),new XlsxWriter.Column("URI",24,0));
            List<List<Object>> twoRows=Arrays.asList(Arrays.asList("API-001","/a"),Arrays.asList("API-002","/b"));
            Path rejectedBook=root.resolve("api-limit.xlsx");
            XlsxWriter bounded=new XlsxWriter(2);
            try {
                bounded.writeApi(rejectedBook,new XlsxWriter.Sheet("목록","목록","",apiColumns,twoRows,2));
                throw new AssertionError("oversized API overview was published");
            } catch(IOException expected){
                check(Files.notExists(rejectedBook)&&!bounded.fitsApiRows(2),"row limit fails without any workbook");
            }
            write(source.resolve("Limits.java"),"import org.springframework.web.bind.annotation.*;"
                    +"@RestController class Limits { @GetMapping(\"/rainfall\") String rainfall(){return \"ready\";}"
                    +"@GetMapping(\"/snowline\") String snowline(){return \"ready\";} }");
            Settings settings=Settings.defaults();
            AnalysisSnapshot snapshot=AnalysisPipeline.analyzeForPublication(new SourceScanner().scan(source,settings),settings,(stage,count)->{});
            Path recovery=root.resolve("api-recovery");
            try(OutputDirectory.Transaction transaction=OutputDirectory.begin(source,recovery)){
                check(new AnalysisReporter(bounded).write(transaction,snapshot,new OutputPlan("xlsx",null),settings,"").exitCode==3,
                        "row limit yields the partial-success exit");
                transaction.commit();
            }
            check(verify(recovery)==0&&!Files.exists(recovery.resolve(ApiOverview.FILE)),"row-limit recovery published and verified");
            String recoveryData=new String(Files.readAllBytes(recovery.resolve("analysis-result.json")),StandardCharsets.UTF_8);
            check(recoveryData.contains("/rainfall")&&recoveryData.contains("/snowline"),"both APIs preserved in JSON");
            Path recoveryManifest=recovery.resolve("manifest.json");
            String recoveryRecord=new String(Files.readAllBytes(recoveryManifest),StandardCharsets.UTF_8);
            Files.write(recoveryManifest,recoveryRecord.replace(ApiOverview.FILE,"unexpected.xlsx").getBytes(StandardCharsets.UTF_8));
            check(verify(recovery)==2,"row-limit reason requires the official workbook");
            Files.write(recoveryManifest,recoveryRecord.replace("analysis-result.json","another-output.json").getBytes(StandardCharsets.UTF_8));
            check(verify(recovery)==2,"row-limit reason requires a published recovery JSON");
            List<Object> entries=new ArrayList<>();for(Map.Entry<String,String> e:batch.written.entrySet())entries.add(Json.object("name",e.getKey(),"status","WRITTEN","sha256",e.getValue()));
            entries.add(Json.object("name","01-API-Analysis.xlsx","status","FAILED","errorCode","JAA_EXPORT_IO"));
            Path manifest=dir.resolve("manifest.json");try(java.io.Writer w=Files.newBufferedWriter(manifest,StandardCharsets.UTF_8)){Json.write(w,Json.object("status","PARTIAL","exitCode",3,"outputs",entries));}
            ReportIntegrity.Result valid=ReportIntegrity.verifyForPublication(dir);check(valid.matches()&&valid.failedOutputs.size()==1&&valid.expected==2,"partial manifest accepted for publication");
            check(verify(dir)==0,"independent hash verification of successfully written files");
            Path secure=PrivateOutput.directory(root.resolve("private"));
            Path data=secure.resolve("generated.json");
            PrivateOutput.text(data,"{}");
            if(Files.getFileStore(secure).supportsFileAttributeView("posix")){
                check(java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(secure)).equals("rwx------"),"private directory mode");
                check(java.nio.file.attribute.PosixFilePermissions.toString(Files.getPosixFilePermissions(data)).equals("rw-------"),"private file mode");
            }else if(Files.getFileStore(secure).supportsFileAttributeView("acl")){
                java.nio.file.attribute.AclFileAttributeView acl=Files.getFileAttributeView(data,java.nio.file.attribute.AclFileAttributeView.class);
                check(acl.getAcl().size()==1&&acl.getAcl().get(0).principal().equals(acl.getOwner()),"owner-only file ACL");
            }
            write(dir.resolve("01-API-Analysis.xlsx"),"unexpected");check(verify(dir)==3,"failed output unexpectedly present");Files.delete(dir.resolve("01-API-Analysis.xlsx"));
            String original=new String(Files.readAllBytes(manifest),StandardCharsets.UTF_8);
            Files.write(manifest,original.replace("PARTIAL","COMPLETE").getBytes(StandardCharsets.UTF_8));check(verify(dir)==2,"complete with failed output rejected");
            Files.write(manifest,original.replace("\"FAILED\"","\"UNKNOWN\"").getBytes(StandardCharsets.UTF_8));check(verify(dir)==2,"invalid failed status rejected");
            Files.write(manifest,original.getBytes(StandardCharsets.UTF_8));Files.delete(dir.resolve("diagnostics.json"));check(verify(dir)==3,"missing written file rejected");
            String shortDetail=String.join("\n",Collections.nCopies(10,"정적 분석 근거"));
            String longDetail=String.join("\n",Collections.nCopies(CellLayout.MAX_LINES+1,"정적 분석 근거"));
            List<XlsxWriter.Column> columns=Arrays.asList(new XlsxWriter.Column("API ID",76,0),new XlsxWriter.Column("근거",55,1));
            List<List<Object>> rows=Arrays.asList(Arrays.<Object>asList("short",shortDetail),Arrays.<Object>asList("long",longDetail));
            XlsxWriter.Sheet sheet=new XlsxWriter.Sheet("계약","계약","",columns,rows,1,ReportLanguage.of("ko"),true);
            Path report=root.resolve("physical.xlsx");
            new XlsxWriter(6).writeParts(report,Collections.singletonList(sheet));
            try(java.util.zip.ZipFile archive=new java.util.zip.ZipFile(report.toFile())){
                javax.xml.parsers.DocumentBuilderFactory factory=javax.xml.parsers.DocumentBuilderFactory.newInstance();
                factory.setNamespaceAware(true);
                try(java.io.InputStream sheetXml=archive.getInputStream(archive.getEntry("xl/worksheets/sheet1.xml"))){
                    String ns="http://schemas.openxmlformats.org/spreadsheetml/2006/main";
                    org.w3c.dom.NodeList lines=factory.newDocumentBuilder().parse(sheetXml).getElementsByTagNameNS(ns,"row");
                    check(lines.getLength()==6&&!Files.exists(root.resolve("physical-part002.xlsx")),"compact sheets split only at the physical limit");
                    check(lines.item(3).getTextContent().contains(shortDetail)&&lines.item(3).getTextContent().contains("1/1"),"ordinary multiline record fits on one row");
                    org.w3c.dom.Element extra=(org.w3c.dom.Element)lines.item(5);
                    check(extra.getAttribute("hidden").equals("1")&&extra.getTextContent().contains("2/2"),"physical overflow is grouped and preserves its identity");
                }
            }
            System.out.println("Output batch checks: "+checks+" passed");
        }finally{try(java.util.stream.Stream<Path> paths=Files.walk(root)){for(Path path:paths.sorted(Comparator.reverseOrder()).toArray(Path[]::new))Files.deleteIfExists(path);}}
    }
}
