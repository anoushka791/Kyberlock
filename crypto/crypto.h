#pragma once
#include <string>
#include <vector>

using namespace std;

uintmax_t get_file_size(const string& path);
double generate_keys(int algo_id, const string& output_prefix);
double encrypt_file(const string& input_path, const string& output_path,
                   const string& pubkey_path, const int algo_id);
double decrypt_file(const string& input_path, const string& output_path,
                    const string& privkey_path, const int algo_id);
void benchmark_gen( const vector<int> &algo_id_list, const vector<int> &size_num_list,
                    const int iterations);
