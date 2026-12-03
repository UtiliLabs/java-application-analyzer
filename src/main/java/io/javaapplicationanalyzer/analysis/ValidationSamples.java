package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.analysis.syntax.Syntax.*;
import io.javaapplicationanalyzer.model.WireShape;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.*;
import java.util.function.Function;

/**
 * Bean Validation의 검증 가능한 선언 범위에서만 합성값을 생성한다.
 * 원본 예제값·실제 사용자 정보·임의 정규식 실행을 사용하지 않는다.
 * 교차 제약, 사용자 검증기, 그룹별 실행 상태는 이 분석기의 보증 대상이 아니다.
 */
final class ValidationSamples {
    private ValidationSamples() { }

    /** 명시적인 선언 제약과 생성 실패 원인을 함께 반환한다. */
    static final class Result {
        final Object value;
        final List<String> constraints;
        final String failure;
        final List<WireShape.Constraint> limits;
        Result(List<WireShape.Constraint> limits,Object value, List<String> constraints, String failure) {
            this.limits=Collections.unmodifiableList(new ArrayList<>(limits));
            this.value = value;
            this.constraints = Collections.unmodifiableList(new ArrayList<>(constraints));
            this.failure = failure;
        }
    }

    /** 지원된 제약만 정확히 합성하고, 모호한 조건은 호출 불가로 기록한다. */
    static Result generate(VariableTree variable, Function<Tree,String> resolver, Object initial) {
        return generate(variable,resolver,initial,variable.getType().toString());
    }
    /** 구체 제네릭으로 해석한 타입에 동일한 제약 검증을 적용한다. */
    static Result generate(VariableTree variable, Function<Tree,String> resolver, Object initial,String resolvedType) {
        List<String> facts = new ArrayList<>();
        List<WireShape.Constraint> limits = new ArrayList<>();
        String failure = "";
        int minSize = 0, maxSize = 256;
        BigDecimal lower = null, upper = null;
        boolean lowerExclusive = false, upperExclusive = false, nonBlank = false, email = false, nullOnly = false, nonNull = false;
        Boolean requiredBoolean = null; boolean sizeDeclared = false;
        String pattern = null;
        int integerDigits = -1, fractionDigits = -1;
        for (AnnotationTree annotation : variable.getModifiers().getAnnotations()) {
            String fq = resolver.apply(annotation.getAnnotationType());
            if (!fq.startsWith("javax.validation.constraints.") && !fq.startsWith("jakarta.validation.constraints.")) continue;
            String name = fq.substring(fq.lastIndexOf('.') + 1);
            try {
                switch (name) {
                    case "NotNull": nonNull = true; facts.add(name); break;
                    case "NotBlank": nonNull = true; nonBlank = true; limits.add(limit(WireShape.Limit.NON_EMPTY)); minSize = Math.max(minSize, 1); facts.add(name); break;
                    case "NotEmpty": nonNull = true; limits.add(limit(WireShape.Limit.NON_EMPTY)); minSize = Math.max(minSize, 1); facts.add(name); break;
                    case "Null": nullOnly = true; facts.add(name); break;
                    case "Size": {
                        sizeDeclared = true;
                        long min = integer(annotation,"min",0), max = integer(annotation,"max",Integer.MAX_VALUE);
                        if (min < 0 || max < min || min > Integer.MAX_VALUE || max > Integer.MAX_VALUE) throw new IllegalArgumentException();
                        limits.add(new WireShape.Constraint(WireShape.Limit.SIZE,BigDecimal.valueOf(min),max==Integer.MAX_VALUE?null:BigDecimal.valueOf(max),false));
                        minSize = Math.max(minSize,(int)min); maxSize = Math.min(maxSize,(int)max);
                        facts.add(name+"(min="+min+", max="+max+")"); break;
                    }
                    case "Min": case "DecimalMin": case "Positive": case "PositiveOrZero": {
                        BigDecimal v = name.startsWith("Positive") ? BigDecimal.ZERO : decimal(annotation,name.equals("Min"));
                        boolean exclusive = name.equals("Positive") || name.equals("DecimalMin") && !bool(annotation,"inclusive",true);
                        if (lower == null || v.compareTo(lower)>0) { lower=v; lowerExclusive=exclusive; }
                        else if(v.compareTo(lower)==0)lowerExclusive|=exclusive;
                        limits.add(new WireShape.Constraint(WireShape.Limit.LOWER,v,null,exclusive));
                        facts.add(name+"(하한="+v.toPlainString()+", 포함="+!exclusive+")"); break;
                    }
                    case "Max": case "DecimalMax": case "Negative": case "NegativeOrZero": {
                        BigDecimal v = name.startsWith("Negative") ? BigDecimal.ZERO : decimal(annotation,name.equals("Max"));
                        boolean exclusive = name.equals("Negative") || name.equals("DecimalMax") && !bool(annotation,"inclusive",true);
                        if (upper == null || v.compareTo(upper)<0) { upper=v; upperExclusive=exclusive; }
                        else if(v.compareTo(upper)==0)upperExclusive|=exclusive;
                        limits.add(new WireShape.Constraint(WireShape.Limit.UPPER,v,null,exclusive));
                        facts.add(name+"(상한="+v.toPlainString()+", 포함="+!exclusive+")"); break;
                    }
                    case "Digits": {
                        long integer = integer(annotation,"integer",-1), fraction = integer(annotation,"fraction",-1);
                        if(integer<0||fraction<0||integer>Integer.MAX_VALUE||fraction>Integer.MAX_VALUE)throw new IllegalArgumentException();
                        integerDigits=integerDigits<0?(int)integer:Math.min(integerDigits,(int)integer);
                        fractionDigits=fractionDigits<0?(int)fraction:Math.min(fractionDigits,(int)fraction);
                        facts.add("Digits(integer="+integer+", fraction="+fraction+")");break;
                    }
                    case "Email": email=true; limits.add(limit(WireShape.Limit.EMAIL)); facts.add(name); if(arg(annotation,"regexp")!=null||arg(annotation,"flags")!=null)failure="사용자 이메일 패턴 미해결"; break;
                    case "Pattern": {
                        facts.add("Pattern(정규식 원문 비출력)");
                        Object declared=constant(arg(annotation,"regexp"));
                        if(!(declared instanceof String)||arg(annotation,"flags")!=null||pattern!=null&&!pattern.equals(declared))failure="사용자 정규식은 자동 실행하지 않음 — 복합 조건 미해결";
                        else pattern=(String)declared;
                        break;
                    }
                    case "AssertTrue": case "AssertFalse": {
                        boolean expected = name.equals("AssertTrue"); facts.add(name);
                        limits.add(limit(expected?WireShape.Limit.TRUE:WireShape.Limit.FALSE));
                        if(requiredBoolean != null && requiredBoolean != expected) failure="논리 제약 충돌";
                        requiredBoolean = expected; break;
                    }
                    default: facts.add(name+"(미지원 선언)"); failure="지원하지 않는 검증 제약";
                }
            } catch (IllegalArgumentException | ArithmeticException ex) { facts.add(name+"(값 미해결)"); failure="제약값 정적 해석 실패"; }
        }
        if(facts.isEmpty())return new Result(limits,initial,facts,"");
        if(!failure.isEmpty())return new Result(limits,null,facts,failure);
        if(nullOnly)return new Result(limits,null,facts,nonNull?"Null/NotNull 충돌":"null 전용 요청은 수동 구성");
        if(pattern!=null&&(!(initial instanceof String)||email))return new Result(limits,null,facts,"정규식 적용 타입 또는 이메일 복합 조건 미해결");
        if(integerDigits>=0&&!(initial instanceof Number))return new Result(limits,null,facts,"Digits 적용 타입 미지원");
        if(minSize>maxSize)return new Result(limits,null,facts,"문자열/컬렉션 길이 충돌 또는 안전 상한 초과");
        // Boolean 제약은 문자열 등 다른 타입에 적용하지 않는다. true/false 실제 합성값을 선택한다.
        if(initial instanceof Boolean){
            if(nonBlank||email||sizeDeclared||minSize>0||lower!=null||upper!=null)return new Result(limits,null,facts,"논리 타입 제약 충돌 또는 미지원");
            return new Result(limits,requiredBoolean==null?initial:requiredBoolean,facts,"");
        }
        if(requiredBoolean!=null)return new Result(limits,null,facts,"논리 제약 적용 타입 미지원");
        if(initial instanceof String){
            if(lower!=null||upper!=null)return new Result(limits,null,facts,"문자열 숫자 제약 미지원");
            String value=pattern!=null?BoundedPatternSample.generate(pattern,minSize,maxSize):email?"user@example.com":(String)initial;
            if(value==null)return new Result(limits,null,facts,"사용자 정규식은 자동 실행하지 않음 — 지원 문법 또는 길이 충돌");
            if(email&&(value.length()<minSize||value.length()>maxSize))return new Result(limits,null,facts,"이메일 길이 합성 범위 초과");
            if(!email&&pattern==null){StringBuilder b=new StringBuilder();int length=Math.max(minSize,Math.min(maxSize,value.length()));while(b.length()<length)b.append('x');value=b.toString();}
            if(nonBlank&&value.trim().isEmpty())return new Result(limits,null,facts,"공백 금지 제약 충돌");
            return new Result(limits,value,facts,"");
        }
        if(initial instanceof Number){
            if(nonBlank||email||sizeDeclared||minSize>0||maxSize<256)return new Result(limits,null,facts,"숫자 타입의 문자열/길이 제약 미해결");
            // 실제 합성 객체의 정밀 숫자 타입은 선언 import와 동일한 해석 결과에서만 생성된다.
            String type=initial instanceof BigDecimal?"BigDecimal":initial instanceof BigInteger?"BigInteger":resolvedType.replace("java.lang.","");
            boolean integral=type.matches("byte|Byte|short|Short|int|Integer|long|Long|BigInteger");
            BigDecimal n=new BigDecimal(initial.toString());
            if(integerDigits>=0){
                if(!integral&&!type.equals("BigDecimal"))return new Result(limits,null,facts,"부동소수점 Digits 적용 미해결");
                // 소스에 선언된 숫자 자릿수 상한 안에서 유한한 십진 격자를 선택한다.
                // 큰 제약은 작은 합성값으로 충족할 수 있도록 내부 생성 상한만 제한한다.
                int scale=integral?0:Math.min(fractionDigits,12);
                BigDecimal step=BigDecimal.ONE.scaleByPowerOfTen(-scale);
                BigDecimal max=BigDecimal.ONE.scaleByPowerOfTen(Math.min(integerDigits,21)).subtract(step);
                if(lower==null||lower.compareTo(max.negate())<0){lower=max.negate();lowerExclusive=false;}
                if(upper==null||upper.compareTo(max)>0){upper=max;upperExclusive=false;}
                BigDecimal lo=lower.setScale(scale,java.math.RoundingMode.CEILING);
                BigDecimal hi=upper.setScale(scale,java.math.RoundingMode.FLOOR);
                if(lowerExclusive&&lo.compareTo(lower)==0)lo=lo.add(step);
                if(upperExclusive&&hi.compareTo(upper)==0)hi=hi.subtract(step);
                if(lo.compareTo(hi)>0)return new Result(limits,null,facts,"숫자 자릿수·범위 제약 충돌 또는 합성 상한");
                lower=lo;upper=hi;lowerExclusive=upperExclusive=false;
                n=n.setScale(scale,java.math.RoundingMode.DOWN);
            }
            if(integral){
                if(lower!=null)lower=new BigDecimal(lower.setScale(0,java.math.RoundingMode.CEILING).toBigInteger().add(lowerExclusive&&lower.stripTrailingZeros().scale()<=0?BigInteger.ONE:BigInteger.ZERO));
                if(upper!=null)upper=new BigDecimal(upper.setScale(0,java.math.RoundingMode.FLOOR).toBigInteger().subtract(upperExclusive&&upper.stripTrailingZeros().scale()<=0?BigInteger.ONE:BigInteger.ZERO));
                lowerExclusive=upperExclusive=false;
            }
            if(lower!=null&&(n.compareTo(lower)<0||lowerExclusive&&n.compareTo(lower)==0))n=lower.add(lowerExclusive?new BigDecimal("0.01"):BigDecimal.ZERO);
            if(upper!=null&&(n.compareTo(upper)>0||upperExclusive&&n.compareTo(upper)==0))n=upper.subtract(upperExclusive?new BigDecimal("0.01"):BigDecimal.ZERO);
            if(!within(n,lower,upper,lowerExclusive,upperExclusive))return new Result(limits,null,facts,"숫자 제약 충돌 또는 합성 실패");
            try{
                Object value;
                switch(type){case "byte":case "Byte":value=n.byteValueExact();break;case "short":case "Short":value=n.shortValueExact();break;case "int":case "Integer":value=n.intValueExact();break;case "long":case "Long":value=n.longValueExact();break;case "float":case "Float":value=n.floatValue();break;case "double":case "Double":value=n.doubleValue();break;case "BigDecimal":value=n;break;case "BigInteger":value=n.toBigIntegerExact();break;default:return new Result(limits,null,facts,"숫자 타입 미지원");}
                BigDecimal actual=new BigDecimal(value.toString());if(!within(actual,lower,upper,lowerExclusive,upperExclusive))return new Result(limits,null,facts,"숫자 표현 범위 초과");
                if(integerDigits>=0){BigDecimal digits=actual.stripTrailingZeros();int fractional=Math.max(0,digits.scale()),whole=actual.signum()==0?0:Math.max(0,digits.precision()-digits.scale());if(whole>integerDigits||fractional>fractionDigits)return new Result(limits,null,facts,"숫자 자릿수 표현 범위 초과");}
                return new Result(limits,value,facts,"");
            }catch(IllegalArgumentException|ArithmeticException e){return new Result(limits,null,facts,"숫자 타입 범위 초과");}
        }
        if(initial instanceof List){
            List<?> values=(List<?>)initial;if(nonBlank||email||lower!=null||upper!=null)return new Result(limits,null,facts,"컬렉션 타입 제약 미해결");
            if(values.size()<minSize||values.size()>maxSize){
                // 배열과 List는 같은 합성 원소의 반복이 허용된다. Set/Collection은 구체 구현의 중복 정책 미확인.
                String declared=resolvedType;boolean repeatable=declared.endsWith("[]")||declared.matches("(?:java\\.util\\.)?List<.*>");
                if(!repeatable||values.isEmpty())return new Result(limits,null,facts,"컬렉션 길이/제약의 자동 합성 미지원");
                int length=Math.max(minSize,Math.min(maxSize,values.size()));List<Object> expanded=new ArrayList<>();for(int i=0;i<length;i++)expanded.add(values.get(i%values.size()));
                if(!boundedShape(expanded))return new Result(limits,null,facts,"합성 객체 크기 안전 상한 초과");
                return new Result(limits,expanded,facts,"");
            }
        }else if(initial instanceof Map && sizeDeclared)return new Result(limits,null,facts,"객체 속성 수 제약 미해결");
        else if(nonBlank||email||lower!=null||upper!=null||minSize>0||maxSize<256)return new Result(limits,null,facts,"객체 제약 자동 합성 미지원");
        return new Result(limits,initial,facts,initial==null?"타입 구조 미해결":"");
    }

    /** 중첩 목록의 반복 참조도 실제 직렬화 노드 수로 계산한다. 과도한 합성 JSON을 차단한다. */
    static boolean boundedShape(Object value){return withinShape(value,new int[]{10000},0);}
    private static boolean withinShape(Object value,int[] budget,int depth){
        if(--budget[0]<0||depth>32)return false;
        if(value instanceof Map){for(Object child:((Map<?,?>)value).values())if(!withinShape(child,budget,depth+1))return false;}
        else if(value instanceof List){for(Object child:(List<?>)value)if(!withinShape(child,budget,depth+1))return false;}
        return true;
    }
    /** 합성 숫자 자체가 선언 범위를 충족하는지 최종 확인한다. */
    private static boolean within(BigDecimal value,BigDecimal lower,BigDecimal upper,boolean le,boolean ue){return (lower==null||value.compareTo(lower)>0||!le&&value.compareTo(lower)==0)&&(upper==null||value.compareTo(upper)<0||!ue&&value.compareTo(upper)==0);}
    /** 어노테이션의 이름 있는 인자만 읽고 코드 실행은 하지 않는다. */
    private static ExpressionTree arg(AnnotationTree a,String key){for(ExpressionTree e:a.getArguments())if(e instanceof AssignmentTree){AssignmentTree x=(AssignmentTree)e;if(x.getVariable().toString().equals(key))return x.getExpression();}else if(key.equals("value"))return e;return null;}
    /** 음수 리터럴도 상수 표현식으로 한정하여 읽는다. */
    private static Object constant(ExpressionTree e){if(e instanceof LiteralTree)return ((LiteralTree)e).getValue();if(e instanceof UnaryTree&&e.getKind()==Tree.Kind.UNARY_MINUS){Object v=constant(((UnaryTree)e).getExpression());if(v instanceof Number)return new BigDecimal(v.toString()).negate();}throw new IllegalArgumentException();}
    private static long integer(AnnotationTree a,String name,long fallback){ExpressionTree e=arg(a,name);if(e==null)return fallback;Object v=constant(e);if(!(v instanceof Number))throw new IllegalArgumentException();return new BigDecimal(v.toString()).longValueExact();}
    private static boolean bool(AnnotationTree a,String name,boolean fallback){ExpressionTree e=arg(a,name);if(e==null)return fallback;Object v=constant(e);if(!(v instanceof Boolean))throw new IllegalArgumentException();return (Boolean)v;}
    private static BigDecimal decimal(AnnotationTree a,boolean numeric){Object value=constant(arg(a,"value"));if(numeric&&!(value instanceof Number)||!numeric&&!(value instanceof String))throw new IllegalArgumentException();String text=value.toString();if(!text.matches("-?[0-9]{1,20}(?:\\.[0-9]{1,12})?"))throw new IllegalArgumentException();return new BigDecimal(text);}
    private static WireShape.Constraint limit(WireShape.Limit kind){return new WireShape.Constraint(kind,null,null,false);}
}
