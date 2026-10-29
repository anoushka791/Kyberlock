#include <iostream>
#include "cli/cli_handler.h"

int run_cli_tool(int argc, char* argv[]) 
{
    if (argc < 2) 
    {
        std::cerr << "Usage: ./pqc -tool <command> [options...]" << std::endl;
        return 1;
    }


    if (argc < 3) 
    {
        std::cerr << "Error: Incomplete command." << std::endl;
        return 1;
    }

    std::string command = argv[1];
    return handle_cli_command(command, argc - 1, argv + 1);
}

int main(int argc, char* argv[]) 
{
    return run_cli_tool(argc, argv);
}

