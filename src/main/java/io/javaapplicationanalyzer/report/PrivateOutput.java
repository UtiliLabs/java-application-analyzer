package io.javaapplicationanalyzer.report;

import java.io.BufferedWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.nio.file.attribute.*;
import java.util.*;

/** 새 산출물은 본문을 쓰기 전에 OS가 지원하는 소유자 전용 권한을 적용한다. */
final class PrivateOutput {
    private static final Set<PosixFilePermission> DIRECTORY=PosixFilePermissions.fromString("rwx------");
    private static final Set<PosixFilePermission> FILE=PosixFilePermissions.fromString("rw-------");
    private enum Policy { POSIX, ACL, UNSUPPORTED }

    private PrivateOutput(){}

    private static Policy policy(Path existing)throws IOException{
        FileStore store=Files.getFileStore(existing);
        if(store.supportsFileAttributeView(PosixFileAttributeView.class))return Policy.POSIX;
        return store.supportsFileAttributeView(AclFileAttributeView.class)?Policy.ACL:Policy.UNSUPPORTED;
    }

    static Path directory(Path path)throws IOException{
        Policy policy=policy(path.getParent());
        return protect(Files.createDirectory(path,attributes(path,policy,true)),policy);
    }

    static Path temporaryDirectory(Path parent)throws IOException{
        Policy policy=policy(parent);
        return protect(Files.createTempDirectory(parent,".jaa-export-",attributes(parent,policy,true)),policy);
    }

    static Path temporaryWorkbook(Path parent)throws IOException{
        Policy policy=policy(parent);
        return protect(Files.createTempFile(parent,".jaa-xlsx-",".tmp",attributes(parent,policy,false)),policy);
    }

    static BufferedWriter writer(Path path)throws IOException{
        Path absolute=path.toAbsolutePath();
        Policy policy=policy(absolute.getParent());
        protect(Files.createFile(absolute,attributes(absolute,policy,false)),policy);
        return Files.newBufferedWriter(absolute,StandardCharsets.UTF_8,StandardOpenOption.WRITE,LinkOption.NOFOLLOW_LINKS);
    }

    static void text(Path path,String value)throws IOException{
        try(BufferedWriter output=writer(path)){output.write(value);}
    }

    private static FileAttribute<?>[] attributes(Path path,Policy policy,boolean directory)throws IOException{
        if(policy==Policy.POSIX)return new FileAttribute<?>[]{PosixFilePermissions.asFileAttribute(directory?DIRECTORY:FILE)};
        if(policy==Policy.UNSUPPORTED)return new FileAttribute<?>[0];
        UserPrincipal user=path.getFileSystem().getUserPrincipalLookupService().lookupPrincipalByName(System.getProperty("user.name"));
        List<AclEntry> acl=ownerAcl(user);
        return new FileAttribute<?>[]{new FileAttribute<List<AclEntry>>(){
            public String name(){return "acl:acl";}
            public List<AclEntry> value(){return acl;}
        }};
    }

    private static List<AclEntry> ownerAcl(UserPrincipal owner){
        return Collections.singletonList(AclEntry.newBuilder().setType(AclEntryType.ALLOW).setPrincipal(owner)
                .setPermissions(EnumSet.allOf(AclEntryPermission.class)).build());
    }

    /** Windows의 상속 ACE는 빈 파일·디렉터리에서만 제거하고 적용 결과를 확인한다. */
    private static Path protect(Path created,Policy policy)throws IOException{
        if(policy!=Policy.ACL)return created;
        try{
            AclFileAttributeView view=Files.getFileAttributeView(created,AclFileAttributeView.class,LinkOption.NOFOLLOW_LINKS);
            List<AclEntry> expected=ownerAcl(view.getOwner());
            if(!view.getAcl().equals(expected))view.setAcl(expected);
            if(!view.getAcl().equals(expected))throw new IOException("출력 ACL을 소유자 전용으로 제한할 수 없습니다.");
            return created;
        }catch(IOException|RuntimeException error){
            try{Files.deleteIfExists(created);}catch(IOException cleanup){error.addSuppressed(cleanup);}
            throw error;
        }
    }

    static String permissionNotice(Path existing)throws IOException{
        Policy policy=policy(existing);
        if(policy==Policy.UNSUPPORTED)return "이 파일시스템은 POSIX 권한 또는 ACL을 지원하지 않습니다.";
        if(policy==Policy.POSIX&&!DIRECTORY.containsAll(Files.getPosixFilePermissions(existing,LinkOption.NOFOLLOW_LINKS)))
            return "기존 출력 디렉터리의 그룹·기타 사용자 권한을 확인하세요. 생성 파일은 별도로 보호합니다.";
        if(policy==Policy.ACL){
            AclFileAttributeView view=Files.getFileAttributeView(existing,AclFileAttributeView.class,LinkOption.NOFOLLOW_LINKS);
            UserPrincipal owner=view.getOwner();
            if(view.getAcl().stream().anyMatch(entry->entry.type()==AclEntryType.ALLOW&&!entry.principal().equals(owner)))
                return "기존 출력 디렉터리의 공유 ACL을 확인하세요. 생성 파일은 별도로 보호합니다.";
        }
        return "";
    }
}
