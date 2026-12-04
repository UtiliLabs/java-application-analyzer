package io.javaapplicationanalyzer.report;

import io.javaapplicationanalyzer.model.RunCancellation;
import java.io.IOException;
import java.nio.file.*;
import java.util.*;

/** Isolates each logical exporter in a private workspace. Only complete files enter the publication set. */
final class OutputBatch {
    interface Writer { void write(Path workspace) throws IOException; }
    private final Path root;
    private final OutputDirectory.Transaction transaction;
    final Map<String,String> written=new TreeMap<>();
    final Set<String> failed=new TreeSet<>();
    OutputBatch(Path root){this(root,null);}
    OutputBatch(Path root,OutputDirectory.Transaction transaction){this.root=root;this.transaction=transaction;}
    boolean write(String name,Writer writer)throws IOException {
        RunCancellation.check();
        if(!ReportIntegrity.safeName(name))throw new IllegalArgumentException("Invalid output basename");
        if(written.containsKey(name)||failed.contains(name)||Files.exists(root.resolve(name),LinkOption.NOFOLLOW_LINKS))throw new FileAlreadyExistsException(name);
        Path workspace;
        try{workspace=transaction==null?PrivateOutput.temporaryDirectory(root):transaction.workspace();}
        catch(IOException ex){RunCancellation.check();failed.add(name);return false;}
        // 작성 예외를 우선 전달하고 정리 실패는 suppressed로 함께 전달한다.
        try (Workspace workspaceLease = new Workspace(workspace)) {
            return writeWorkspace(name,writer,workspaceLease.path);
        }
    }

    private boolean writeWorkspace(String name,Writer writer,Path workspace)throws IOException {
        List<Path> moved=new ArrayList<>();Map<String,String> hashes=new TreeMap<>();
        try {
            writer.write(workspace);RunCancellation.check();
            try(DirectoryStream<Path> stream=Files.newDirectoryStream(workspace)) {
                for(Path file:stream){String n=file.getFileName().toString();
                    boolean part=name.endsWith(".xlsx")&&n.matches(java.util.regex.Pattern.quote(name.substring(0,name.length()-5))+"-part[0-9]{3,}\\.xlsx");
                    if(!ReportIntegrity.safeName(n)||!(n.equals(name)||part)||!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS))throw new IOException("Invalid exporter output");
                    if(written.containsKey(n)||failed.contains(n)||Files.exists(root.resolve(n),LinkOption.NOFOLLOW_LINKS))throw new FileAlreadyExistsException(n);
                    hashes.put(n,AnalysisReporter.hash(file));
                }
            }
            if(!hashes.containsKey(name))throw new IOException("Missing exporter output");
            for(String n:hashes.keySet()){RunCancellation.check();Path dest=root.resolve(n);Files.move(workspace.resolve(n),dest);moved.add(dest);}
            written.putAll(hashes);return true;
        } catch(FileAlreadyExistsException ex){rollback(moved,ex);throw ex;}
        catch(IOException ex){if (!rollback(moved,ex)) throw ex;RunCancellation.check();failed.add(name);return false;}
        catch(RuntimeException ex){rollback(moved,ex);throw ex;}
    }
    /** 기록되지 않은 파일이 남으면 부분 성공 게시도 차단한다. */
    private static boolean rollback(List<Path> paths,Exception original) {
        boolean clean = true;
        for (Path path : paths) try { Files.delete(path); }
        catch (IOException cleanup) { original.addSuppressed(cleanup); clean = false; }
        return clean;
    }

    private final class Workspace implements java.io.Closeable {
        final Path path;
        Workspace(Path path) { this.path = path; }
        @Override public void close() throws IOException {
            if (transaction != null) {
                transaction.releaseWorkspace(path);
                return;
            }
            try (DirectoryStream<Path> stream = Files.newDirectoryStream(path)) {
                for (Path file : stream) {
                    if (!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS)) throw new IOException("Unexpected exporter workspace entry");
                    Files.delete(file);
                }
            }
            Files.delete(path);
        }
    }
}
