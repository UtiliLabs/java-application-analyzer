package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.config.JsonReader;
import io.javaapplicationanalyzer.config.Yaml;
import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.*;

/** 명세 숫자 범위와 복합 제약의 합성 경계를 검증한다. */
public final class SpecConstraintBoundaryTest {
    private static int checks;

    public static void main(String[] args){
        for(String token:Arrays.asList("3e-99","3e-100","3e-101","3e99","3e100","3e101",
                digits(39),digits(40),digits(41))){
            BigDecimal expected=new BigDecimal(token);
            boolean within=expected.precision()<=40&&Math.abs(expected.scale())<=100;
            for(String kind:Arrays.asList("number","integer")){
                boolean supported=within&&(kind.equals("number")||expected.stripTrailingZeros().scale()<=0);
                SpecConstraints fromJson=constraints(json("{\"type\":\""+kind+"\",\"enum\":["+token+"]}"));
                SpecConstraints fromYaml=constraints(map(Yaml.parseSpecification(("type: "+kind+"\nenum: ["+token+"]")
                        .getBytes(StandardCharsets.UTF_8)).root()));
                check(fromJson.complete==supported&&fromYaml.complete==supported,"numeric boundary "+kind+" "+token);
                if(supported){
                    Object value=SpecConstraints.sample(fromJson.shape,BigDecimal.ONE);
                    check(value instanceof BigDecimal&&expected.compareTo((BigDecimal)value)==0,"exact sample "+token);
                }
            }
        }
        check(!constraints(json("{\"type\":\"number\",\"enum\":[1.5,2e101]}")).complete,"mixed out-of-range values");
        check(!constraints(json("{\"type\":\"number\",\"default\":"+digits(101)+"}")).complete,"oversized numeric default");
        check(!constraints(json("{\"type\":\"array\",\"items\":{\"type\":\"number\",\"enum\":[2e-101]}}")).complete,"array element range");
        check(!constraints(json("{\"oneOf\":[{\"type\":\"number\",\"enum\":[1.5]},{\"type\":\"number\",\"enum\":[1.50]}]}"))
                .complete,"numeric equivalence and exclusive alternatives");
        SpecConstraints alternatives=constraints(json("{\"anyOf\":[{\"type\":\"number\",\"enum\":[30e100]},"
                +"{\"type\":\"number\",\"enum\":[4.25]}]}"));
        check(alternatives.complete&&new BigDecimal("30e100").equals(SpecConstraints.sample(alternatives.shape,BigDecimal.ONE)),
                "preserve the exact accepted representation after branch deduplication");
        System.out.println("Specification numeric boundary checks: "+checks+" passed");
    }

    private static SpecConstraints constraints(Map<String,Object> data){
        return SpecConstraints.read(data,false,true,SpecConstraintBoundaryTest::map,0);
    }
    private static Map<String,Object> json(String text){return map(JsonReader.parseSpecification(text));}
    @SuppressWarnings("unchecked")
    private static Map<String,Object> map(Object node){return (Map<String,Object>)node;}
    private static String digits(int count){return String.join("",Collections.nCopies(count,"8"));}
    private static void check(boolean ok,String reason){if(!ok)throw new AssertionError(reason);checks++;}
}
