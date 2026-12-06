require "mcp"

class RunTool < MCP::Tool
  def self.call(command:, server_context:)
    @command = command
    run
  end

  def self.run
    system(@command)
  end
end
