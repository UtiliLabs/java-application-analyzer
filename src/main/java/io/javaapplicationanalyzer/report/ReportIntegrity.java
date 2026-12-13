package io.javaapplicationanalyzer.report;

import io.javaapplicationanalyzer.config.JsonReader;
import io.javaapplicationanalyzer.model.SourceFile;
import java.io.*;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.security.*;
import java.util.*;

/** 기존 분석 결과의 manifest와 실제 파일을 읽기 전용으로 대조한다. 분석 정확도나 전자서명을 검증하지 않는다. */
public final class ReportIntegrity {
    static final String XLSX_ROW_LIMIT="XLSX_ROW_LIMIT";
    static final String EXPORT_IO="JAA_EXPORT_IO";
    private static final int MAX_MANIFEST_BYTES=10*1024*1024;
    private ReportIntegrity() { }

    /** 보고서 파일의 확인 건수와 누락·변경 목록. manifest의 분석 상태는 무결성과 별도로 보존한다. */
    public static final class Result {
        public final int matched, expected;
        public final String analysisStatus, publicationStatus;
        public final List<String> problems, failedOutputs;
        private Result(int matched,int expected,String analysisStatus,String publicationStatus,List<String> problems,List<String> failedOutputs){
            this.matched=matched;this.expected=expected;this.analysisStatus=analysisStatus;this.publicationStatus=publicationStatus;
            this.problems=Collections.unmodifiableList(new ArrayList<>(problems));this.failedOutputs=Collections.unmodifiableList(new ArrayList<>(failedOutputs));
        }
        /** 파일 내용이 manifest에 기록된 내용과 일치하는지만 판정한다. */
        public boolean matches(){return problems.isEmpty()&&matched==expected;}
    }

    /** 실제 보고서 폴더에서 링크와 경로 이탈을 금지하고, SHA-256을 스트리밍으로 대조한다. */
    public static Result verify(Path directory)throws IOException { return verify(directory,false); }
    /** 게시 직전에는 선언되지 않은 파일도 거부한다. 사용자 폴더의 일반 검증은 기재 파일만 대조한다. */
    static Result verifyForPublication(Path directory)throws IOException { return verify(directory,true); }
    private static Result verify(Path directory,boolean exact)throws IOException {
        Path root=SourceFile.checkedRealPath(directory);
        checkRoot(root);
        Path manifest=root.resolve("manifest.json");
        BasicFileAttributes before=attributes(manifest);
        if(before.size()>MAX_MANIFEST_BYTES)throw invalid();
        byte[] data;
        try(InputStream in=new SourceFile(manifest,"manifest.json","REPORT",before.size(),before).open();ByteArrayOutputStream buffer=new ByteArrayOutputStream()){
            byte[] block=new byte[8192];int n;
            while((n=in.read(block))!=-1){if(buffer.size()+n>MAX_MANIFEST_BYTES)throw invalid();buffer.write(block,0,n);}
            data=buffer.toByteArray();
        }
        if(!unchanged(before,attributes(manifest)))throw invalid();
        Object parsed=JsonReader.parse(StandardCharsets.UTF_8.newDecoder().decode(ByteBuffer.wrap(data)).toString());
        if(!(parsed instanceof Map))throw invalid();
        Map<?,?> document=(Map<?,?>)parsed;Object status=document.get("status"),outputs=document.get("outputs");
        if(!(status instanceof String)||!Arrays.asList("PARTIAL","COMPLETE","SUCCESS","FAILED").contains(status)||!(outputs instanceof List)||((List<?>)outputs).isEmpty())throw invalid();
        Object analysisStatus=document.containsKey("analysisStatus")?document.get("analysisStatus"):status;
        if(!(analysisStatus instanceof String)||!Arrays.asList("PARTIAL","COMPLETE","SUCCESS","FAILED").contains(analysisStatus)||(!"PARTIAL".equals(status)&&!status.equals(analysisStatus)))throw invalid();
        Map<String,String> expected=new LinkedHashMap<>();Set<String> folded=new HashSet<>();List<String> failed=new ArrayList<>();
        boolean excelRecovery=false;
        // manifest는 신뢰할 수 없는 입력이다. 파일명·중복·해시 형식을 모두 검사한 뒤에만 파일을 읽는다.
        for(Object item:(List<?>)outputs){
            if(!(item instanceof Map))throw invalid();Map<?,?> entry=(Map<?,?>)item;
            Object name=entry.get("name"),hash=entry.get("sha256");
            if(!(name instanceof String))throw invalid();String n=(String)name;
            if(!safeName(n)||!folded.add(n.toLowerCase(Locale.ROOT)))throw invalid();
            Object outputStatus=entry.get("status");
            if("FAILED".equals(outputStatus)){
                Object code=entry.get("errorCode");
                boolean rowLimit=XLSX_ROW_LIMIT.equals(code)&&ApiOverview.FILE.equals(n);
                if(!"PARTIAL".equals(status)||entry.containsKey("sha256")||!(EXPORT_IO.equals(code)||rowLimit))throw invalid();
                excelRecovery|=rowLimit;
                failed.add(n);continue;
            }
            if(!(hash instanceof String)||!((String)hash).matches("[a-f0-9]{64}"))throw invalid();
            if(outputStatus!=null&&!Arrays.asList("WRITTEN","WRITTEN_PARTIAL").contains(outputStatus))throw invalid();
            expected.put(n,(String)hash);
        }
        for(String required:Arrays.asList("analysis.log","diagnostics.json"))if(!expected.containsKey(required)&&!failed.contains(required))throw invalid();
        if(expected.isEmpty()||excelRecovery&&!expected.containsKey("analysis-result.json"))throw invalid();
        if(!failed.isEmpty()&&(!(document.get("exitCode") instanceof Number)||!"3".equals(document.get("exitCode").toString())))throw invalid();
        int matched=0;List<String> problems=new ArrayList<>();
        for(String name:failed)if(Files.exists(root.resolve(name),LinkOption.NOFOLLOW_LINKS))problems.add(name+": failed output unexpectedly exists");
        for(Map.Entry<String,String> item:expected.entrySet()){
            checkRoot(root);Path file=root.resolve(item.getKey());
            if(!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS)){problems.add(item.getKey()+": 누락 또는 일반 파일 아님");continue;}
            try{BasicFileAttributes start=attributes(file);String actual=sha256(file,start);BasicFileAttributes end=attributes(file);
                if(!unchanged(start,end)||!actual.equals(item.getValue()))problems.add(item.getKey()+": 내용 불일치 또는 읽는 중 변경");else matched++;
            }catch(IOException e){problems.add(item.getKey()+": 읽기 실패");}
        }
        if(exact){
            try(DirectoryStream<Path> files=Files.newDirectoryStream(root)){
                for(Path file:files){String name=file.getFileName().toString();if(!name.equals("manifest.json")&&!expected.containsKey(name))problems.add("manifest에 없는 게시 파일");}
            }
        }
        checkRoot(root);if(!unchanged(before,attributes(manifest)))throw invalid();
        return new Result(matched,expected.size(),(String)analysisStatus,(String)status,problems,failed);
    }
    /** Shared basename contract for writers and independent verification. */
    static boolean safeName(String n){return n!=null&&n.matches("[A-Za-z0-9][A-Za-z0-9._-]{0,199}")&&!n.endsWith(".")&&!n.equalsIgnoreCase("manifest.json")&&!n.matches("(?i)(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(?:\\..*)?");}
    /** 출력 파일은 직접 지정된 실제 디렉터리에 있어야 한다. 부모 링크도 거부한다. */
    private static void checkRoot(Path root)throws IOException{
        if(!Files.isDirectory(root,LinkOption.NOFOLLOW_LINKS)||!root.toRealPath().equals(root))throw invalid();
        Path cursor=root.getRoot();for(Path component:root){cursor=cursor.resolve(component);if(Files.isSymbolicLink(cursor))throw invalid();}
    }
    /** 장치 파일, 디렉터리, 링크를 일반 보고서로 읽지 않는다. */
    private static BasicFileAttributes attributes(Path file)throws IOException{
        BasicFileAttributes a=Files.readAttributes(file,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);
        if(!a.isRegularFile())throw invalid();return a;
    }
    /** 읽기 전후 크기, 수정 시각 및 사용 가능한 파일 키를 비교한다. */
    private static boolean unchanged(BasicFileAttributes a,BasicFileAttributes b){
        return a.size()==b.size()&&a.lastModifiedTime().equals(b.lastModifiedTime())&&Objects.equals(a.fileKey(),b.fileKey());
    }
    /** 파일을 메모리에 전부 적재하지 않고 표준 JDK 해시로 검사한다. */
    private static String sha256(Path file,BasicFileAttributes start)throws IOException{
        try{MessageDigest digest=MessageDigest.getInstance("SHA-256");try(InputStream in=new SourceFile(file,file.getFileName().toString(),"REPORT",start.size(),start).open()){byte[] b=new byte[8192];int n;while((n=in.read(b))!=-1)digest.update(b,0,n);}
            StringBuilder hex=new StringBuilder(64);for(byte b:digest.digest())hex.append(String.format(Locale.ROOT,"%02x",b&255));return hex.toString();
        }catch(NoSuchAlgorithmException e){throw new IllegalStateException(e);}
    }
    /** 손상된 manifest의 실제 내용을 오류에 노출하지 않는다. */
    private static IllegalArgumentException invalid(){return new IllegalArgumentException("JAA_REPORT_MANIFEST_INVALID");}
}
