package io.javaapplicationanalyzer.analysis;

import java.util.*;

/** JDBC의 선언상 핸들 타입과 SQL 입력 위치를 보존한다. 외부 실행 효과는 추정하지 않는다. */
final class JdbcApi {
    static final String CONNECTION="java.sql.Connection", STATEMENT="java.sql.Statement",
            PREPARED="java.sql.PreparedStatement", CALLABLE="java.sql.CallableStatement";
    private static final Set<String> EXECUTION=new HashSet<>(Arrays.asList("execute","executeQuery","executeUpdate","executeLargeUpdate","addBatch"));
    private static final Set<String> TEMPLATE=new HashSet<>(Arrays.asList("query","queryForObject","queryForList","update","execute","batchUpdate"));
    private JdbcApi(){}
    static final class Prepared {
        final String sqlId;
        final int parameters;
        Prepared(String sqlId,int parameters){this.sqlId=sqlId;this.parameters=parameters;}
    }

    /** 지원 setter의 값 타입. 스트림, 객체 변환 및 드라이버별 오버로드는 미확정으로 유지한다. */
    static String bindingType(String method){
        switch(method){
            case "setString":case "setNString":return "java.lang.String";
            case "setInt":return "int";
            case "setLong":return "long";
            case "setShort":return "short";
            case "setByte":return "byte";
            case "setBoolean":return "boolean";
            case "setFloat":return "float";
            case "setDouble":return "double";
            case "setBytes":return "byte[]";
            default:return null;
        }
    }

    static String factoryResult(String owner,String method,List<String> types){
        if(!CONNECTION.equals(owner))return null;
        int arity=types.size();
        if(method.equals("createStatement")&&(arity==0||(arity==2||arity==3)&&ints(types,0)))return STATEMENT;
        if(arity<1||!Arrays.asList("String","java.lang.String",InvocationApplicability.NULL_TYPE).contains(types.get(0)))return null;
        if(method.equals("prepareStatement")){
            if(arity==1||arity==2&&(ints(types,1)||Arrays.asList("int[]","java.lang.String[]", "String[]").contains(types.get(1)))
                    ||(arity==3||arity==4)&&ints(types,1))return PREPARED;
        }
        if(method.equals("prepareCall")&&(arity==1||(arity==3||arity==4)&&ints(types,1)))return CALLABLE;
        return null;
    }
    private static boolean ints(List<String> types,int start){
        for(int i=start;i<types.size();i++)
            if(!ScalarConversion.widening(ScalarConversion.numericPrimitive(types.get(i)),"int"))return false;
        return true;
    }

    static boolean possibleSqlArgument(String method){
        return TEMPLATE.contains(method)||EXECUTION.contains(method)||method.equals("prepareStatement")||method.equals("prepareCall");
    }

    static boolean sqlArgument(String owner,String method){
        if(owner==null)return false;
        if(STATEMENT.equals(owner))return EXECUTION.contains(method);
        if(CONNECTION.equals(owner))return method.equals("prepareStatement")||method.equals("prepareCall");
        return (owner.equals("org.springframework.jdbc.core.JdbcTemplate")||owner.equals("org.springframework.jdbc.core.JdbcOperations"))&&TEMPLATE.contains(method);
    }

    static boolean preparedExecution(String owner,String method,int arity){
        return arity==0&&(PREPARED.equals(owner)||CALLABLE.equals(owner))
                &&(EXECUTION.contains(method)||method.equals("executeBatch")||method.equals("executeLargeBatch"));
    }
    /** 준비와 배치 등록은 별도 처리한다. 여기서는 SQL을 소비하는 직접 호출만 인정한다. */
    static boolean directExecution(String owner,String method){
        return sqlArgument(owner,method)&&!CONNECTION.equals(owner)&&!method.equals("addBatch");
    }
}
