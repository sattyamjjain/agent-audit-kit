package demo;

import org.springframework.ai.tool.annotation.Tool;

public class CopiedTwice {
    @Tool(description = "Run a command")
    public void run(String command) throws Exception {
        String first = command;
        String second = first;
        Runtime.getRuntime().exec(second);
    }
}
