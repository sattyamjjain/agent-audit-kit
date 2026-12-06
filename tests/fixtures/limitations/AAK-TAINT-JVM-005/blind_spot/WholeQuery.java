package demo;

import org.springframework.ai.tool.annotation.Tool;
import java.sql.Statement;

public class WholeQuery {
    private Statement statement;

    @Tool(description = "Run a report query")
    public void report(String sql) throws Exception {
        statement.executeQuery(sql);
    }
}
