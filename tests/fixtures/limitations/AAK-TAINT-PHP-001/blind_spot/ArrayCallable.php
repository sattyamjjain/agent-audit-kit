<?php

use Mcp\Server;

final class Commands
{
    public function run(string $command): string
    {
        return (string) shell_exec($command);
    }
}

$server = Server::builder()->addTool([Commands::class, 'run'], 'run')->build();
