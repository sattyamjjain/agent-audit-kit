package demo

import com.example.annotations.Tool

class Commands {
    // A `Tool` annotation of another package: not a tool an agent calls.
    @Tool
    fun run(command: String) {
        Runtime.getRuntime().exec(command)
    }
}
