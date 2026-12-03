package io.javaapplicationanalyzer.model;

import java.io.IOException;
import java.io.InputStream;
import java.io.FilterInputStream;
import java.nio.channels.Channels;
import java.nio.channels.SeekableByteChannel;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.BasicFileAttributeView;
import java.util.*;

/** 파일 목록에는 본문 및 절대경로를 직렬화하지 않는다. 읽기 직전 파일 경로와 유형을 재검증한다. */
public final class SourceFile {
    public enum Scope {
        MAIN, TEST;

        /** 모듈의 src/test 아래에 있는 선언과 리소스에 동일한 범위를 부여한다. */
        public static Scope forPath(String relativePath) {
            String path = "/" + relativePath.toLowerCase(Locale.ROOT) + "/";
            return path.contains("/src/test/") ? TEST : MAIN;
        }

        public boolean canSee(Scope declaration, boolean sameModule) {
            return declaration == MAIN || this == TEST && sameModule;
        }
    }
    public final String relativePath, kind;
    public final long bytes;
    public final Scope scope;
    private final Path path;
    private final BasicFileAttributes scanned;
    /** 내부 읽기 경로와 외부 표시용 상대 경로를 분리하여 저장한다. */
    public SourceFile(Path path, String relativePath, String kind, long bytes) {
        this(path, relativePath, kind, bytes, null);
    }
    /** 탐색 당시 속성을 보존하여 읽기 전후 입력 변경을 검출한다. */
    public SourceFile(Path path, String relativePath, String kind, long bytes, BasicFileAttributes scanned) {
        this.path = path.toAbsolutePath().normalize(); this.relativePath = relativePath; this.kind = kind; this.bytes = bytes; this.scanned = scanned;
        this.scope = Scope.forPath(relativePath);
    }
    /** 분석기 전용 파일 읽기 경로를 반환한다. 보고서에는 출력하지 않는다. */
    public Path path() { return path; }

    /**
     * 읽기 전용 스트림을 열고 심볼릭 링크, 비정상 파일 및 파일 교체의 근거를 확인한다.
     * 경로 경쟁을 완전히 차단하는 OS별 디렉터리 핸들 격리와는 별개이다.
     * @return 호출자가 닫아야 하는 스트림
     * @throws IOException 파일 교체·경로 이탈 의심 또는 읽기 오류
     */
    public InputStream open() throws IOException {
        if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();
        Path real = checkedRealPath(path);
        BasicFileAttributes before = regularAttributes(real);
        if (scanned != null && !same(scanned, before)) throw new IOException("source changed since scan");
        SeekableByteChannel channel = openAnchored(real, before);
        try {
            // 채널을 연 사이 파일이나 상위 경로가 변경되었는지 재검사한다.
            BasicFileAttributes after = verify(real);
            if (!same(before, after)) throw new IOException("source changed");
            return new FilterInputStream(Channels.newInputStream(channel)) {
                private boolean closed;
                private long remaining=before.size();
                /** 장시간 읽기 중 취소 요청을 즉시 전달한다. */
                @Override public int read(byte[] b,int off,int len)throws IOException{if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();if(len==0)return 0;if(remaining==0){if(super.read()!=-1)throw new IOException("source grew during read");return -1;}int n=super.read(b,off,(int)Math.min(len,remaining));if(n>=0)remaining-=n;return n;}
                @Override public int read()throws IOException{if(Thread.currentThread().isInterrupted())throw new java.util.concurrent.CancellationException();int value=super.read();if(value!=-1){if(remaining==0)throw new IOException("source grew during read");remaining--;}return value;}
                @Override public void close() throws IOException {
                    if (closed) return;
                    closed = true;
                    super.close();
                    if (!same(before, verify(real))) throw new IOException("source changed during read");
                }
            };
        } catch (IOException | RuntimeException failure) {
            try { channel.close(); } catch (IOException suppressed) { failure.addSuppressed(suppressed); }
            throw failure;
        }
    }

    /** 지원 파일시스템에서는 열린 디렉터리 핸들을 따라가며 상위 경로 교체 경쟁을 줄인다.
     * SecureDirectoryStream이 없는 OS에서는 기존 경로 전후 검사를 유지한다. */
    private static SeekableByteChannel openAnchored(Path real,BasicFileAttributes expected)throws IOException{
        try(DirectoryStream<Path> first=Files.newDirectoryStream(real.getRoot())){
            if(!(first instanceof SecureDirectoryStream))return Files.newByteChannel(real,StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS);
            SecureDirectoryStream<Path> current=(SecureDirectoryStream<Path>)first;
            List<SecureDirectoryStream<Path>> opened=new ArrayList<>();
            SeekableByteChannel channel=null;
            try{
                for(int i=0;i<real.getNameCount()-1;i++){
                    current=current.newDirectoryStream(real.getName(i),LinkOption.NOFOLLOW_LINKS);
                    opened.add(current);
                }
                Path name=real.getFileName();
                BasicFileAttributeView view=current.getFileAttributeView(name,BasicFileAttributeView.class,LinkOption.NOFOLLOW_LINKS);
                BasicFileAttributes found=view.readAttributes();
                if(!found.isRegularFile()||!same(expected,found))throw new IOException("source changed before anchored open");
                Set<OpenOption> options=new HashSet<>();options.add(StandardOpenOption.READ);options.add(LinkOption.NOFOLLOW_LINKS);
                channel=current.newByteChannel(name,options);
                if(!same(found,view.readAttributes()))throw new IOException("source changed during anchored open");
                // 열린 채널은 디렉터리 핸들과 독립적으로 원래 파일을 참조한다.
                for(int i=opened.size()-1;i>=0;i--)opened.get(i).close();opened.clear();
                SeekableByteChannel result=channel;channel=null;return result;
            }finally{
                if(channel!=null)channel.close();
                for(int i=opened.size()-1;i>=0;i--)opened.get(i).close();
            }
        }
    }

    /** 파일 식별자·크기·수정 시간 비교. 동일 메타데이터로 복원한 경쟁은 검출할 수 없다. */
    private static boolean same(BasicFileAttributes a, BasicFileAttributes b) {
        return Objects.equals(a.fileKey(), b.fileKey()) && a.size() == b.size() && a.lastModifiedTime().equals(b.lastModifiedTime());
    }

    /**
     * 읽을 경로의 실제 이름을 확인한다. Windows 단축 이름은 정상적으로 정규화하고
     * 심볼릭 링크나 정션에 의한 대상 변경은 거부한다.
     * @throws IOException 경로를 확인할 수 없거나 링크를 경유하는 경우
     */
    public static Path checkedRealPath(Path requested) throws IOException {
        Path path = requested.toAbsolutePath().normalize();
        Path cursor = path.getRoot();
        for (Path component : path) {
            cursor = cursor.resolve(component);
            if (Files.isSymbolicLink(cursor)) throw new IOException("source link");
        }
        Path real = path.toRealPath();
        if (!real.equals(path) && !real.equals(path.toRealPath(LinkOption.NOFOLLOW_LINKS))) {
            throw new IOException("source path changed");
        }
        return real;
    }

    private BasicFileAttributes verify(Path expected) throws IOException {
        if (!checkedRealPath(path).equals(expected)) throw new IOException("source path changed");
        return regularAttributes(expected);
    }

    private static BasicFileAttributes regularAttributes(Path real) throws IOException {
        BasicFileAttributes attributes = Files.readAttributes(real, BasicFileAttributes.class, LinkOption.NOFOLLOW_LINKS);
        if (!attributes.isRegularFile()) throw new IOException("source not regular");
        return attributes;
    }
}
