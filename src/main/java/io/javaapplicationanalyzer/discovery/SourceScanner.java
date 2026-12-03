package io.javaapplicationanalyzer.discovery;

import io.javaapplicationanalyzer.model.*;
import io.javaapplicationanalyzer.config.Settings;
import io.javaapplicationanalyzer.config.RelativeGlob;
import java.io.IOException;
import java.nio.file.*;
import java.nio.file.attribute.BasicFileAttributes;
import java.util.*;

/** 심볼릭 링크를 따라가지 않는 제한된 파일 탐색. 대상 프로젝트는 실행하지 않는다. */
public final class SourceScanner {
    /** 이미 로드한 분석기 설정의 탐색 분류. */
    public static final String ANALYZER_CONFIG = "JAA_CONFIG";
    /** 분석 대상이 아닌 생성물·VCS·IDE 디렉터리의 기본 이름 목록. */
    private static final Set<String> EXCLUDED = new HashSet<>(Arrays.asList(".git", ".gradle", ".idea", ".svn", "target", "build", "out", "node_modules", "jaa-report", "generated-sources", "generated-test-sources"));
    /** 기반 단계의 파일별 실제 읽기 상한(10 MiB). */
    public static final long MAX_BYTES = 10L * 1024 * 1024;
    public static final int MAX_DEPTH = 128, MAX_FILES = 100000;
    /**
     * 루트 하위의 지원 후보 파일을 상대 경로 기준으로 결정적으로 수집한다.
     *
     * @param root 호출자가 검증한 입력 루트
     * @return 발견 파일, 제외 수, 탐색 제한 및 접근 실패 진단
     * @throws IOException 순회 초기화 등의 파일시스템 오류
     */
    public Inventory scan(Path root) throws IOException {return scan(root,Settings.defaults());}
    /** 유효 설정의 크기·깊이·테스트 포함 및 제외 규칙을 적용한다. */
    public Inventory scan(Path root,Settings settings) throws IOException {
        List<RelativeGlob> matchers=new ArrayList<>();for(String glob:settings.exclude)matchers.add(new RelativeGlob(glob));
        final List<SourceFile> files = new ArrayList<>(); final List<Diagnostic> diagnostics = new ArrayList<>(); final int[] excluded = {0}, visited = {0};
        final Set<String> candidates=new LinkedHashSet<>();
        // FOLLOW_LINKS를 사용하지 않아 외부 경로 이동과 링크 순환을 피한다.
        Files.walkFileTree(root, EnumSet.noneOf(FileVisitOption.class), settings.maxDepth, new SimpleFileVisitor<Path>() {
            /** 보고서 경로는 플랫폼에 관계없이 슬래시 구분의 상대 경로를 사용한다. */
            private String rel(Path file) { return root.relativize(file).toString().replace(java.io.File.separatorChar,'/'); }
            /** 이름 및 경로에 따라 기본 제외 여부를 결정한다. */
            private boolean excluded(Path path) {
                String n = path.getFileName().toString().toLowerCase(Locale.ROOT);
                String relative = rel(path);
                if(EXCLUDED.contains(n)||!settings.includeTests&&SourceFile.Scope.forPath(relative)==SourceFile.Scope.TEST)return true;
                for(RelativeGlob m:matchers)if(m.matches(relative))return true;
                return false;
            }
            /** 소스 내용 없이 제한 사유와 사용자 조치를 기록한다. */
            private void note(String code, Path file, String reason, String action) { diagnostics.add(new Diagnostic(code, rel(file), Confidence.PARTIAL, reason, action)); }
            /** 파일과 디렉터리를 모두 계산하여 탐색량을 제한한다. */
            private boolean limit(Path path) { if (Thread.currentThread().isInterrupted()) throw new java.util.concurrent.CancellationException(); if (++visited[0] <= MAX_FILES) return false; note("SCAN_LIMIT", path, "탐색 항목 상한 도달", "분석 범위를 분리하여 실행하세요."); return true; }
            /** 제외 대상 디렉터리와 Windows 정션은 내부 항목을 탐색하지 않는다. */
            @Override public FileVisitResult preVisitDirectory(Path dir, BasicFileAttributes attrs) {
                if (limit(dir)) return FileVisitResult.TERMINATE;
                if (attrs.isOther()) {
                    excluded[0]++;
                    note("SCAN_LINK", dir, "디렉터리 재분석 지점 제외", "필요한 소스를 루트 내 일반 파일로 준비하세요.");
                    return FileVisitResult.SKIP_SUBTREE;
                }
                if (!dir.equals(root) && excluded(dir)) { excluded[0]++; return FileVisitResult.SKIP_SUBTREE; }
                return FileVisitResult.CONTINUE;
            }
            /** 일반 파일만 수집하며 링크·깊이·크기 제한을 진단한다. */
            @Override public FileVisitResult visitFile(Path file, BasicFileAttributes attrs) {
                if (limit(file)) return FileVisitResult.TERMINATE;
                if (attrs.isSymbolicLink()) { excluded[0]++; note("SCAN_LINK", file, "심볼릭 링크 제외", "필요한 소스를 루트 내 일반 파일로 준비하세요."); return FileVisitResult.CONTINUE; }
                if (attrs.isDirectory()) { note("SCAN_DEPTH", file, "탐색 깊이 상한 도달", "분석 루트를 좁히세요."); return FileVisitResult.CONTINUE; }
                if (!attrs.isRegularFile() || excluded(file)) { excluded[0]++; return FileVisitResult.CONTINUE; }
                boolean analyzerConfig=settings.isConfigurationFile(file);
                String kind=analyzerConfig?ANALYZER_CONFIG:kind(file.getFileName().toString());
                if (kind == null) { excluded[0]++; return FileVisitResult.CONTINUE; }
                if(!candidates.add(rel(file))){note("SCAN_DUPLICATE",file,"동일 탐색 후보 경로 중복","입력 경로를 확인하세요.");return FileVisitResult.CONTINUE;}
                if (!analyzerConfig&&attrs.size() > settings.maxFileBytes) { note("SCAN_SIZE", file, "파일 크기 상한 초과", "파일을 분리하거나 후속 설정 지원을 확인하세요."); return FileVisitResult.CONTINUE; }
                files.add(new SourceFile(file, rel(file), kind, attrs.size(), attrs)); return FileVisitResult.CONTINUE;
            }
            /** 일부 접근 실패는 나머지 파일 탐색을 중단시키지 않는다. */
            @Override public FileVisitResult visitFileFailed(Path file, IOException error) { note("SCAN_READ", file, "파일 또는 디렉터리 접근 실패", "읽기 권한과 경로를 확인하세요."); return FileVisitResult.CONTINUE; }
            /** 디렉터리 순회 중 발생한 오류도 부분 결과에 남긴다. */
            @Override public FileVisitResult postVisitDirectory(Path dir, IOException error) { if (error != null) note("SCAN_READ", dir, "디렉터리 순회 실패", "읽기 권한을 확인하세요."); return FileVisitResult.CONTINUE; }
        });
        // 파일 시스템의 순회 순서에 결과가 의존하지 않도록 정렬한다.
        files.sort(Comparator.comparing(f -> f.relativePath)); diagnostics.sort(Comparator.comparing((Diagnostic d) -> d.path).thenComparing(d -> d.code));
        boolean traversalComplete=diagnostics.stream().noneMatch(d->!d.code.equals("SCAN_SIZE"));
        return new Inventory(files, diagnostics, excluded[0],new Inventory.DiscoveryProof(candidates,traversalComplete));
    }
    /** 파일명·확장자로 발견 유형만 분류한다. 분석 성공 여부와는 별개이다. */
    private static String kind(String name) {
        String n = name.toLowerCase(Locale.ROOT);
        if (n.equals("pom.xml") || n.endsWith(".gradle") || n.endsWith(".gradle.kts")) return "BUILD";
        if (n.endsWith(".java")) return "JAVA";
        if (n.endsWith(".xml")) return "XML";
        if (n.endsWith(".sql")) return "SQL";
        if (n.endsWith(".yml") || n.endsWith(".yaml") || n.endsWith(".properties")) return "CONFIG";
        if (n.endsWith(".json")) return "JSON";
        return null;
    }
}
