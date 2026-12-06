package demo;

import org.springframework.ai.tool.annotation.Tool;

public class Helper {
    @Tool(description = "Run a command")
    public void run(String command) throws Exception {
        start(command);
    }

    private void start(String c) throws Exception {
        Runtime.getRuntime().exec(c);
    }
}
