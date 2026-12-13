package io.javaapplicationanalyzer.report;

import io.javaapplicationanalyzer.model.RunCancellation;
import io.javaapplicationanalyzer.model.SourceFile;
import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.BasicFileAttributeView;
import java.util.*;

/** 기존 파일을 덮어쓰지 않고 입력 루트 밖에 새 디렉터리를 준비한다. */
public final class OutputDirectory {
    /** 출력 경로 검증용 정적 유틸리티. */
    private OutputDirectory() { }
    /**
     * 입력 루트와 출력 경로가 겹치지 않는지, 기존 결과가 있는지 읽기 전용으로 검사한다.
     * @return 정규화된 출력 후보 경로
     * @throws IOException 디렉터리 조회 오류
     */
    public static Path validate(Path root, Path requested) throws IOException {
        Path target = requested.toAbsolutePath().normalize();
        Path cursor = target.getRoot();
        Path existing = cursor;
        for (Path component : target) {
            cursor = cursor.resolve(component);
            try { requireDirectory(cursor); }
            catch (NoSuchFileException missing) { break; }
            existing = cursor;
        }
        // 기존 조상의 실제 경로에서부터 판정해야 단축 이름을 통해 분석 루트에 새 디렉터리를 만드는 일을 방지한다.
        Path resolved = SourceFile.checkedRealPath(existing).resolve(existing.relativize(target));
        requireSeparate(SourceFile.checkedRealPath(root), resolved);
        if (existing.equals(target)) {
            try (DirectoryStream<Path> ds = Files.newDirectoryStream(resolved)) {
                if (ds.iterator().hasNext()) throw new InvalidOutputPath("OUTPUT_NOT_EMPTY","기존 결과가 있는 출력 경로입니다.");
            }
        }
        return resolved;
    }
    /** 경로 검사 후 디렉터리를 준비하고 실제 경로가 입력과 겹치지 않는지 재검사한다. */
    public static Path prepare(Path root, Path requested) throws IOException {
        Path target = validate(root,requested);
        Path cursor=target.getRoot();
        for(Path component:target){
            cursor=cursor.resolve(component);
            try { requireDirectory(cursor); }
            catch (NoSuchFileException missing) {
                if (!SourceFile.checkedRealPath(cursor.getParent()).equals(cursor.getParent())) {
                    throw new IOException("출력 상위 경로 변경 감지");
                }
                try { PrivateOutput.directory(cursor); }
                catch (FileAlreadyExistsException concurrent) { requireDirectory(cursor); }
            }
        }
        Path real = SourceFile.checkedRealPath(target);
        requireSeparate(SourceFile.checkedRealPath(root), real);
        return real;
    }
    /** 디렉터리로 보고되는 Windows 정션과 기타 재분석 지점도 출력 조상에서 거부한다. */
    private static void requireDirectory(Path cursor) throws IOException {
        BasicFileAttributes found = attributes(cursor);
        if (!found.isDirectory() || found.isOther()) {
            throw new InvalidOutputPath("OUTPUT_TYPE","출력 경로는 링크가 없는 디렉터리여야 합니다.");
        }
    }
    private static void requireSeparate(Path root, Path target) {
        if (target.startsWith(root) || root.startsWith(target)) {
            throw new InvalidOutputPath("OUTPUT_OVERLAP","출력 경로는 입력과 분리해야 합니다.");
        }
    }
    /** 출력 경로 검증 실패를 분석기 내부의 IllegalArgumentException과 구분한다. */
    public static final class InvalidOutputPath extends IllegalArgumentException {
        private static final long serialVersionUID = 1L;
        public final String code;
        private InvalidOutputPath(String code,String message) { super(message); this.code=code; }
    }
    public static final class CleanupFailure extends IOException {
        private static final long serialVersionUID = 1L;
        private CleanupFailure(IOException cause) {
            super(cause instanceof DirectoryNotEmptyException ? "임시 경로에 제거할 수 없는 항목이 있습니다." : "임시 경로 확인 또는 소유 파일 제거에 실패했습니다.", cause);
        }
    }

    /** 출력 전체를 임시 디렉터리에서 생성한 뒤 게시한다. 실패 시 현재 실행의 임시 파일만 정리한다. */
    public static final class Transaction implements AutoCloseable {
        private final Path root,target,stage;
        private final BasicFileAttributes targetIdentity,stageIdentity;
        private final Map<Path,BasicFileAttributes> published = new LinkedHashMap<>();
        private final Map<Path,BasicFileAttributes> workspaces = new HashMap<>();
        private boolean committed,closed;
        private Transaction(Path root,Path target,Path stage,BasicFileAttributes targetIdentity,BasicFileAttributes stageIdentity){this.root=root;this.target=target;this.stage=stage;this.targetIdentity=targetIdentity;this.stageIdentity=stageIdentity;}
        /** 작성기는 이 디렉터리 외부에 산출물을 쓰면 안 된다. */
        public Path stage(){return stage;}
        /** 최종 경로는 사용자에게 안내할 때만 사용한다. */
        public Path target(){return target;}
        public String permissionNotice()throws IOException{return PrivateOutput.permissionNotice(target);}
        Path workspace()throws IOException {
            verifyStage();
            Path workspace=PrivateOutput.temporaryDirectory(stage);
            workspaces.put(workspace.getFileName(),attributes(workspace));
            return workspace;
        }
        void releaseWorkspace(Path workspace)throws IOException{
            Path name=workspace.getFileName();
            BasicFileAttributes identity=workspaces.get(name);
            try {
                verifyStage();
                try(DirectoryStream<Path> stream=Files.newDirectoryStream(stage)){
                    if(stream instanceof SecureDirectoryStream){
                        SecureDirectoryStream<Path> directory=(SecureDirectoryStream<Path>)stream;
                        if(!sameIdentity(stageIdentity,directory.getFileAttributeView(BasicFileAttributeView.class).readAttributes()))throw new IOException("임시 경로 교체");
                        deleteAnchored(directory,name,identity,Collections.emptyMap());
                    } else {
                        deleteStage(workspace,identity,false);
                    }
                }
                workspaces.remove(name);
            } catch(IOException failure) {
                throw new CleanupFailure(failure);
            }
        }
        /** 동일 파일시스템 내에서 새 파일만 이동하며 manifest를 마지막에 게시한다. */
        public void commit() throws IOException {
            if(committed||closed)throw new IllegalStateException("출력 게시 중복");
            RunCancellation.check();
            verifyStage();
            java.util.List<Path> files=new java.util.ArrayList<>();try(DirectoryStream<Path> stream=Files.newDirectoryStream(stage)){for(Path file:stream){if(!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS))throw new IOException("출력 파일 유형 오류");files.add(file);}}
            files.sort(java.util.Comparator.comparing((Path p)->p.getFileName().toString().equals("manifest.json")).thenComparing(p->p.getFileName().toString()));
            // 완료 표식이 없는 결과는 게시하지 않는다. 생성기 결함으로 불완전한 결과가 노출되는 것을 방지한다.
            if(files.stream().noneMatch(file -> file.getFileName().toString().equals("manifest.json"))) {
                throw new IOException("출력 manifest 누락");
            }
            // 예약 이후 추가된 외부 파일도 이전 실행의 잔여물과 혼합하지 않는다.
            // 외부 파일은 삭제하지 않고 현재 실행만 실패시킨다.
            try(DirectoryStream<Path> stream=Files.newDirectoryStream(target)) {
                for(Path file:stream)if(!file.equals(stage))throw new FileAlreadyExistsException("출력 디렉터리에 다른 파일 존재");
            }
            // manifest가 존재하는 것만으로는 완성된 결과가 아니다. 파일 목록과 실제 해시를 대조한다.
            try{if(!ReportIntegrity.verifyForPublication(stage).matches())throw new IOException("게시 전 manifest 불일치");}
            catch(IllegalArgumentException invalid){throw new IOException("게시 전 manifest 형식 오류",invalid);}
            // 게시 중 충돌은 기존 파일을 덮어쓰지 않는다.
            for(Path file:files)if(Files.exists(target.resolve(file.getFileName()),LinkOption.NOFOLLOW_LINKS))throw new FileAlreadyExistsException("출력 파일 충돌");
            for(Path file:files){
                RunCancellation.check();
                verifyStage();
                Path dest=target.resolve(file.getFileName());
                BasicFileAttributes identity=attributes(file);
                if(!identity.isRegularFile())throw new IOException("출력 파일 유형 변경");
                if(dest.getFileName().toString().equals("manifest.json")) {
                    RunCancellation.publish(() -> {
                        Files.move(file,dest);
                        committed=true;
                    });
                } else {
                    Files.move(file,dest);
                    published.put(dest,identity);
                }
            }
        }
        /** 최종 디렉터리가 동일 객체이고 입력 루트와 분리되어 있는지 재검사한다. */
        private void verifyTarget()throws IOException{
            if(target.startsWith(root)||root.startsWith(target))throw new IOException("출력 경로 변경 감지");
            verifyDirectory(target,targetIdentity);
        }
        private void verifyStage()throws IOException{
            verifyTarget();
            verifyDirectory(stage,stageIdentity);
        }
        /** 작업 스레드가 닫힌 뒤 소유한 중첩 임시 파일과 미완료 게시 파일을 제거한다. */
        @Override public void close()throws IOException{
            if(closed)return;
            boolean interrupted=Thread.interrupted();
            try {
                verifyTarget();
                verifyStage();
                try(DirectoryStream<Path> stream=Files.newDirectoryStream(target)) {
                    if(stream instanceof SecureDirectoryStream) {
                        SecureDirectoryStream<Path> directory=(SecureDirectoryStream<Path>)stream;
                        if(!sameIdentity(targetIdentity,directory.getFileAttributeView(BasicFileAttributeView.class).readAttributes()))throw new IOException("출력 경로 교체");
                        if(!committed)rollbackPublished(directory);
                        deleteAnchored(directory,stage.getFileName(),stageIdentity,workspaces);
                    } else {
                        if(!committed)rollbackPublished(null);
                        deleteStage(stage,stageIdentity,true);
                    }
                }
                closed=true;
            } catch(IOException failure) {
                throw new CleanupFailure(failure);
            } finally {
                if(interrupted)Thread.currentThread().interrupt();
            }
        }

        private void rollbackPublished(SecureDirectoryStream<Path> anchored)throws IOException{
            for(Map.Entry<Path,BasicFileAttributes> entry:published.entrySet()){
                verifyTarget();
                Path file=entry.getKey();
                Path name=file.getFileName();
                BasicFileAttributes found;
                try {
                    found=anchored==null?attributes(file):anchored.getFileAttributeView(name,BasicFileAttributeView.class,LinkOption.NOFOLLOW_LINKS).readAttributes();
                } catch(NoSuchFileException removed) {
                    continue;
                }
                if(!found.isRegularFile()||!sameIdentity(entry.getValue(),found)
                    ||found.size()!=entry.getValue().size()||!found.lastModifiedTime().equals(entry.getValue().lastModifiedTime()))throw new IOException("게시 파일 교체 감지");
                if(anchored==null)Files.delete(file);else anchored.deleteFile(name);
            }
        }

        private void deleteStage(Path path,BasicFileAttributes identity,boolean stagingRoot)throws IOException{
            verifyDirectory(path,identity);
            try(DirectoryStream<Path> stream=Files.newDirectoryStream(path)){
                for(Path child:stream){
                    verifyStage();
                    verifyDirectory(path,identity);
                    BasicFileAttributes found=attributes(child);
                    BasicFileAttributes owned=stagingRoot?workspaces.get(child.getFileName()):null;
                    if(found.isDirectory()&&owned!=null)deleteStage(child,owned,false);
                    else if(found.isRegularFile())Files.delete(child);
                    else throw new IOException("알 수 없는 임시 경로 유형");
                }
            }
            verifyStage();
            verifyDirectory(path,identity);
            Files.delete(path);
        }
    }

    private static void deleteAnchored(SecureDirectoryStream<Path> parent,Path name,BasicFileAttributes identity,Map<Path,BasicFileAttributes> workspaces)throws IOException{
        try(SecureDirectoryStream<Path> dir=parent.newDirectoryStream(name,LinkOption.NOFOLLOW_LINKS)){
            if(!sameIdentity(identity,dir.getFileAttributeView(BasicFileAttributeView.class).readAttributes()))throw new IOException("임시 경로 교체");
            for(Path child:dir){
                Path base=child.getFileName();
                BasicFileAttributes found=dir.getFileAttributeView(base,BasicFileAttributeView.class,LinkOption.NOFOLLOW_LINKS).readAttributes();
                BasicFileAttributes owned=workspaces.get(base);
                if(found.isDirectory()&&owned!=null)deleteAnchored(dir,base,owned,Collections.emptyMap());
                else if(found.isRegularFile())dir.deleteFile(base);
                else throw new IOException("알 수 없는 임시 경로 유형");
            }
        }
        if(!sameIdentity(identity,parent.getFileAttributeView(name,BasicFileAttributeView.class,LinkOption.NOFOLLOW_LINKS).readAttributes()))throw new IOException("임시 경로 교체");
        parent.deleteDirectory(name);
    }

    private static BasicFileAttributes attributes(Path path)throws IOException{return Files.readAttributes(path,BasicFileAttributes.class,LinkOption.NOFOLLOW_LINKS);}
    private static boolean sameIdentity(BasicFileAttributes expected,BasicFileAttributes found){
        return expected.fileKey()!=null ? expected.fileKey().equals(found.fileKey()) : expected.creationTime().equals(found.creationTime());
    }
    private static void verifyDirectory(Path path,BasicFileAttributes expected)throws IOException{
        BasicFileAttributes found=attributes(path);
        if(!found.isDirectory()||!path.toRealPath().equals(path)||!sameIdentity(expected,found))throw new IOException("출력 디렉터리 변경 감지");
    }
    /** 새 출력 디렉터리를 준비하고 전용 임시 디렉터리를 원자적으로 예약한다. */
    public static Transaction begin(Path root,Path requested)throws IOException{
        Path target=prepare(root,requested);Path stage=target.resolve(".jaa-staging");
        // 같은 출력 경로를 동시에 사용하는 두 실행의 예약 경쟁은 CREATE_DIRECTORY로 차단한다.
        BasicFileAttributes targetIdentity=attributes(target);
        RunCancellation.check();
        PrivateOutput.directory(stage);
        return new Transaction(root,target,stage,targetIdentity,attributes(stage));
    }
}
