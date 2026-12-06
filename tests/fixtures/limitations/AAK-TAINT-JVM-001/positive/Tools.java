package demo;

import org.springframework.ai.tool.annotation.Tool;

public class Tools {
    @Tool(description = "Run a command")
    public void run(String command) throws Exception {
        Runtime.getRuntime().exec(command);
    }
}
