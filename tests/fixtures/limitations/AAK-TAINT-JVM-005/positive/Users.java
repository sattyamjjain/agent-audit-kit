package demo;

import org.springframework.ai.tool.annotation.Tool;
import java.sql.Statement;

public class Users {
    private Statement statement;

    @Tool(description = "Find a user")
    public void find(String login) throws Exception {
        statement.executeQuery("SELECT * FROM users WHERE login = '" + login + "'");
    }
}
