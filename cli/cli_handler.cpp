#include "cli_handler.h"
#include "../crypto/crypto.h"
#include <iostream>
#include <argtable2.h>
#include <vector>
#include <cstring>
#include <filesystem>
#include <algorithm>

using namespace std;
namespace fs = filesystem;

int parse_size_string(const string& size_str) {
    size_t i = 0;
    while (i < size_str.length() && isdigit(size_str[i]))
        ++i;

    if (i == 0) throw invalid_argument("No number found in size string: " + size_str);

    size_t num = stoull(size_str.substr(0, i));
    string suffix = size_str.substr(i);
    
    transform(suffix.begin(), suffix.end(), suffix.begin(), ::tolower);

    if (suffix == "" || suffix == "b")
        return num;
    else if (suffix == "kb")
        return num * 1024ULL;
    else if (suffix == "mb")
        return num * 1024ULL * 1024ULL;
    else if (suffix == "gb")
        return num * 1024ULL * 1024ULL * 1024ULL;
    else {
        cerr<<"Invalid file size "<<size_str<<"\n";
        return -1;
    }
    return 0;   
}

vector<string> algo_list= {"kyber512","kyber768","kyber1024","ecc-p256","ecc-p384"};
int map_algo_id(const std::string& algo)
{

    for(int i=0;i<algo_list.size();i++) {
        if(algo == algo_list[i]) return i;
    }
    cout<< "Unknown Algorithm during Mapping\n";
    return -1;
}

vector<string> split_csv(const string& input) {
    stringstream ss(input);
    string item;
    vector<string> tokens;
    while (getline(ss, item, ',')) {
        item.erase(remove_if(item.begin(), item.end(), ::isspace), item.end());
        if (!item.empty()) tokens.push_back(item);
    }
    return tokens;
}

int handle_cli_command(const std::string& command, int argc, char* argv[]) {
    if (command == "encrypt") {
        struct arg_str *input = arg_str1(nullptr, "input", "<file>", "Input file");
        struct arg_str *output = arg_str1(nullptr, "output", "<file>", "Output file");
        struct arg_str *pubkey = arg_str1(nullptr, "pubkey", "<key>", "Public key file");
        struct arg_str *algo = arg_str1(nullptr, "algorithm", "<alg>", "Algorithm (e.g., kyber1024)");
        struct arg_end *end = arg_end(10);

        void* argtable[] = {input, output, pubkey, algo, end};

        int nerrors = arg_parse(argc, argv, argtable);

        if (nerrors > 0) {
            arg_print_errors(stderr, end, "encrypt");
            std::cerr << "Usage: --input <file> --output <file> --pubkey <key> --algorithm <alg>\n";
            arg_freetable(argtable, sizeof(argtable) / sizeof(argtable[0]));
            return 1;
        }
        string input_path = input->sval[0];
        string output_path = output->sval[0];
        string pubkey_path = pubkey->sval[0];
        string algo_str = algo->sval[0]; 

        arg_freetable(argtable, sizeof(argtable) / sizeof(argtable[0]));

        int algo_id = map_algo_id(algo_str);
        if (algo_id < 0) {
            cerr<< "Invalid Algorithm Cannot encrypt\n";
            return -1;
        }

        auto ends_with = [](const string& str, const std::string& suffix) {
            return str.size() >= suffix.size() &&
                str.compare(str.size() - suffix.size(), suffix.size(), suffix) == 0;
        };
        if (!ends_with(output_path, ".pqc")) {
            cerr << "Error: Output file must have a .pqc extension" << endl;
            return -1;
        }

        if (!ends_with(pubkey_path, ".pub")) {
            cerr << "Error: Public key file must have a .pub extension" << endl;
            return -1;
        }

        if (!fs::exists(pubkey_path)) {
            cerr << "Error: Public key file not found: " << pubkey_path << endl;
            return -1;
        }

        if (!fs::exists(input_path)) {
            cerr << "Error: Input file not found: " << input_path << endl;
            return -1;
        }

        double time = encrypt_file(input_path, output_path,
                   pubkey_path, algo_id);
        if(time < 0) return -1;
        cout << fixed << setprecision(4);
        cout << "Encrypting with "<<algo_list[algo_id]<<" and AES-256 GCM\n";
        cout << "File Encrypted Successfully " << "("<<static_cast<double>(get_file_size(input_path))/(1024*1024)<<" MB + " <<static_cast<double>((get_file_size(output_path)-get_file_size(input_path)))/1024<<" kb overhead)\n";
        cout<<"Encryption Time "<< time/1000<<" ms\n";
        return 0;
    } else if (command == "keygen") {
        struct arg_str *algo = arg_str1(nullptr, "algorithm", "<alg>", "Algorithm (e.g., kyber1024)");
        struct arg_str *output = arg_str1(nullptr, "output", "<file>", "Output file");
        struct arg_end *end = arg_end(10);
        void* argtable[] = {algo, output, end};

        int nerrors = arg_parse(argc, argv, argtable);

        if (nerrors > 0) {
            arg_print_errors(stderr, end, "encrypt");
            std::cerr << "Usage: --algorithm <alg> --output <file>\n";
            arg_freetable(argtable, sizeof(argtable) / sizeof(argtable[0]));
            return 1;
        }
        int algo_id = map_algo_id(algo->sval[0]);
        if (algo_id < 0) {
            cerr << "Invalid Algo, Keys Not generated \n"; 
            return -1;
        }
        string output_path = output->sval[0];
        arg_freetable(argtable, sizeof(argtable) / sizeof(argtable[0]));
        double time = generate_keys(algo_id, output_path);

        if (time < 0) return -1;
        string pub_file = string(output_path) + ".pub";
        string priv_file = string(output_path) + ".priv";
        cout << "Public Key "<<pub_file <<" ("<< get_file_size(pub_file)<<" Bytes) \n";
        cout << "Private Key "<<priv_file <<" ("<< get_file_size(priv_file)<<" Bytes) \n";
        return 0;
    } else if (command == "decrypt") 
    {
        struct arg_str *input = arg_str1(nullptr, "input", "<file>", "Input file");
        struct arg_str *output = arg_str1(nullptr, "output", "<file>", "Output file");
        struct arg_str *privkey = arg_str1(nullptr, "privkey", "<key>", "Private key file");
        struct arg_str *algo = arg_str1(nullptr, "algorithm", "<alg>", "Algorithm (e.g., kyber1024)");
        struct arg_end *end = arg_end(10);
        void* argtable[] = {input, output, privkey, algo, end};

        int nerrors = arg_parse(argc, argv, argtable);

        if (nerrors > 0) 
        {
            arg_print_errors(stderr, end, "encrypt");
            std::cerr << "Usage: --input <file> --output <file> --pubkey <key> --algorithm <alg>\n";
            arg_freetable(argtable, sizeof(argtable) / sizeof(argtable[0]));
            return 1;
        }

        string input_path = input->sval[0];
        string output_path = output->sval[0];
        string privkey_path = privkey->sval[0];
        string algo_str = algo->sval[0];

        arg_freetable(argtable, sizeof(argtable) / sizeof(argtable[0]));

        int algo_id = map_algo_id(algo_str);
        if (algo_id < 0) {
            cerr<< "Invalid Algorithm Cannot encrypt\n";
            return -1;
        }

        auto ends_with = [](const string& str, const std::string& suffix) {
            return str.size() >= suffix.size() &&
                str.compare(str.size() - suffix.size(), suffix.size(), suffix) == 0;
        }; 

        if (!ends_with(input_path, ".pqc")) {
            cerr << "Error: Input file must have a .pqc extension" << endl;
            return -1;
        }

        if (!ends_with(privkey_path, ".priv")) {
            cerr << "Error: Private key file must have a .priv extension" << endl;
            return -1;
        }

        if (!fs::exists(privkey_path)) {
            cerr << "Error: Privkey key file not found: " << privkey_path << endl;
            return -1;
        }

        if (!fs::exists(input_path)) {
            cerr << "Error: Input file not found: " << input_path << endl;
            return -1;
        }

        double time = decrypt_file(input_path, output_path, privkey_path, algo_id);

        if(time < 0) return -1;
        cout<<"Decrypting with "<<algo_list[algo_id]<<" and AES-256 GCM\n";
        cout<<"File Decrypted Succesfully\n";
        cout<<"Decryption Time "<<time/1000<<" ms\n";
        return 0;
    } else if (command == "benchmark") 
    {

        struct arg_str *algos = arg_str1(nullptr, "algorithms", "<list>", "Comma-separated algorithms (e.g., kyber1024,ecc-p384)");
        struct arg_str *sizes = arg_str1(nullptr, "file-sizes", "<list>", "Comma-separated sizes (e.g., 1KB,1MB)");
        struct arg_int *iters = arg_int1(nullptr, "iterations", "<n>", "Number of iterations");
        struct arg_end *end = arg_end(10);
        void *argtable[] = { algos, sizes, iters, end };

        if (arg_nullcheck(argtable) != 0) {
        arg_print_errors(stderr, end, "benchmark");
        return 1;
        }

        int nerrors = arg_parse(argc, argv, argtable);
        if (nerrors > 0) {
            arg_print_errors(stderr, end, "benchmark");
            return 1;
        }
        vector<string> algorithms = split_csv(algos->sval[0]);
        vector<string> file_sizes = split_csv(sizes->sval[0]);
        int iterations = iters->ival[0]; 
        arg_freetable(argtable, sizeof(argtable) / sizeof(argtable[0]));

        vector<int> algo_id_list;
        vector<int> size_num_list;

        for (auto algo:algorithms) 
        {
            int id = map_algo_id(algo);
            if ( id == -1) 
            {
                cerr << "Invalid Algorithm "<<algo<<"\n";
                return -1;
            }
            algo_id_list.push_back(id);
        }

        for (auto size:file_sizes) 
        {
            int size_num = parse_size_string(size);
            if (size_num < 0) {
                return -1;
            }
            size_num_list.push_back(size_num);
        }

        benchmark_gen(algo_id_list, size_num_list, iterations);
        return 0;
    }

    std::cerr << "Unknown command: " << command << "\n";
    return 1;
}
