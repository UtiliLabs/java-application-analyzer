package io.javaapplicationanalyzer.model;
import java.util.Objects;
/** 실제 선언 범위. 표시 문자열이나 호출자 위치로 예외 대상을 추정하지 않는다. */
public final class FindingScope {
    public static final FindingScope UNKNOWN = new FindingScope("", "", "");
    public final String file, className, methodSignature;
    public FindingScope(String file,String className,String methodSignature){
        this.file=Objects.requireNonNull(file);this.className=Objects.requireNonNull(className);this.methodSignature=Objects.requireNonNull(methodSignature);
        if(!methodSignature.isEmpty()&&className.isEmpty())throw new IllegalArgumentException("선언 클래스 필요");
    }
    /** Java 선언을 확인하지 못한 경우 파일 범위까지만 일치할 수 있다. */
    public static FindingScope file(String file){return new FindingScope(file,"","");}
    /** 표시 전용. 이 문자열은 정책 평가의 입력으로 사용하지 않는다. */
    public String displaySuffix(){return className.isEmpty()?"":" / 선언 클래스 "+className+(methodSignature.isEmpty()?"":" / 선언 메서드 "+methodSignature);}
    /** 지정된 모든 조건의 정확한 일치가 필요하다. */
    public boolean matches(String file,String className,String signature){
        return (file.isEmpty()||file.equals(this.file))&&(className.isEmpty()||className.equals(this.className))&&(signature.isEmpty()||signature.equals(methodSignature));
    }
}
