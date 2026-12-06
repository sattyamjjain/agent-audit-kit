package demo;

import org.springframework.ai.tool.annotation.Tool;

public class FixedProgram {
    @Tool(description = "Show a log")
    public void log(String ref) throws Exception {
        new ProcessBuilder("git", "log", ref).start();
    }
}
