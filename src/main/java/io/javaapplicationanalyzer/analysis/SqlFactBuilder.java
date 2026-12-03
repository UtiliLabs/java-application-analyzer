package io.javaapplicationanalyzer.analysis;

import io.javaapplicationanalyzer.model.SqlFact;
import java.util.*;
import java.util.function.Predicate;

/** 파서 전용 누적기. 파싱에 성공하기 전에는 보고서나 외부 결과를 변경하지 않는다. */
final class SqlFactBuilder {
    private static final Set<String> DIALECT_COLUMNS=new HashSet<>(Arrays.asList(
            "ROWNUM","ROWID","ORA_ROWSCN","LEVEL","CONNECT_BY_ISLEAF","CONNECT_BY_ISCYCLE","NEXTVAL","CURRVAL"));
    private final Predicate<String> declaredColumn;
    final List<SqlFact.TableUse> tables=new ArrayList<>();
    final List<SqlFact.ColumnUse> columns=new ArrayList<>();
    final Set<String> diagnostics=new LinkedHashSet<>();
    SqlFactBuilder(Predicate<String> declaredColumn){this.declaredColumn=declaredColumn;}
    void table(String table,String crud){SqlFact.Crud access=SqlFact.Crud.valueOf(crud);if(tables.stream().noneMatch(t->t.table.equals(table)&&t.crud==access))tables.add(new SqlFact.TableUse(table,access));}
    void column(String column,String role,String value,String condition){
        SqlFact.SourceKind kind=value.isEmpty()?SqlFact.SourceKind.NONE:value.startsWith("#{")?SqlFact.SourceKind.NAMED_BINDING:SqlLexicalInput.positional(value)?SqlFact.SourceKind.POSITIONAL_BINDING:SqlLexicalInput.literal(value)?SqlFact.SourceKind.LITERAL:SqlFact.SourceKind.COLUMN;
        if(!tableColumn(column,role)||kind==SqlFact.SourceKind.COLUMN&&!tableColumn(value,role))return;
        SqlFact.Role r=SqlFact.Role.fromLabel(role);
        int position=SqlLexicalInput.position(value);String source=position>0?"?":value;
        if(columns.stream().noneMatch(c->c.column.equals(column)&&c.role==r&&c.sourceKind==kind&&c.source.equals(source)&&c.position==position&&c.condition.equals(condition)))columns.add(new SqlFact.ColumnUse(column,r,kind,source,condition,position));
    }
    /** 방언 특수 이름은 현재 범위의 명시 컬럼 근거가 있을 때만 테이블에 귀속한다. */
    private boolean tableColumn(String qualified,String role){
        String name=qualified.substring(qualified.lastIndexOf('.')+1);
        if(!DIALECT_COLUMNS.contains(name.toUpperCase(Locale.ROOT))||declaredColumn.test(qualified))return true;
        diagnostics.add("방언 의사 컬럼 또는 특수 참조 미해결: "+name+" / "+role);
        return false;
    }
    SqlFact build(SqlFact.Operation operation,boolean where,SqlLexicalInput input,String starTable){
        int positional=input.tokens.stream().mapToInt(SqlLexicalInput::position).max().orElse(0);
        return new SqlFact(SqlFact.Language.SQL,operation,where,input.safeSql,"",tables,columns,diagnostics,starTable,positional);
    }
}
