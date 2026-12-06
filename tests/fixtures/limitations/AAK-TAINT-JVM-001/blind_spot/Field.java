package demo;

import org.springframework.ai.tool.annotation.Tool;

public class Field {
    private String pending;

    @Tool(description = "Queue a command")
    public void queue(String command) {
        this.pending = command;
    }

    public void flush() throws Exception {
        Runtime.getRuntime().exec(pending);
    }
}
