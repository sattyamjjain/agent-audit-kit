package demo;

import com.example.annotations.Tool;

public class Commands {
    // A `Tool` annotation of another package: not a tool an agent calls.
    @Tool
    public void run(String command) throws Exception {
        Runtime.getRuntime().exec(command);
    }
}
