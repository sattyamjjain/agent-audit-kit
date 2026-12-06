package demo;

import org.springframework.ai.tool.annotation.Tool;

public class TwoHops {
    @Tool(description = "Run a command")
    public void run(String command) throws Exception {
        first(command);
    }

    private void first(String c) throws Exception {
        second(c);
    }

    private void second(String c) throws Exception {
        Runtime.getRuntime().exec(c);
    }
}
