#include <iostream>
#include <unistd.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <signal.h>
#include <cstdio>
#include <vector>
#include <string>
#include <iomanip>

/*
./vmtrace -p fifo -n 1 ./short-loop
./vmtrace -p lru -n 1 ./short-loop
./vmtrace -p clock -n 1 ./short-loop
./vmtrace -p lfu -n 1 ./short-loop

./vmtrace -p fifo -n 1 -v ./short-loop
./vmtrace -p lfu -n 1 ./short-loop

./vmtrace -p fifo -n 20 -q ls -l -a
./vmtrace -p lru -n 20 -q ls -l -a
./vmtrace -p clock -n 20 -q ls -l -a
./vmtrace -p lfu -n 20 -q ls -l -a
*/

// Stores information about a page currently in memory
struct Page {
    unsigned long vpn;
    int loaded_at;
    int last_used;
    int frequency;
    bool referenced;
};


// Function declarations
int find_page(std::vector<Page>& pages, unsigned long vpn);

// First In First Out page replacement
bool FIFO(std::vector<Page>& pages, int num_frames,
          unsigned long vpn, int ref_count);

// Least Recently Used page replacement
bool LRU(std::vector<Page>& pages, int num_frames,
         unsigned long vpn, int ref_count);

// Clock page replacement
bool Clock(std::vector<Page>& pages, int num_frames,
           unsigned long vpn, int ref_count, int& hand);

// Least Frequently Used page replacement
bool LFU(std::vector<Page>& pages, int num_frames,
         unsigned long vpn, int ref_count);


int main(int argc, char* argv[]) {

    std::string policy = "";
    bool verbose = false;
    bool quiet = false;
    int num_frames = 10;
    int command_index = 1;

    // Parse command line arguments
    while (command_index < argc) {

        std::string arg = argv[command_index];

        if (arg == "-p") {
            if (command_index + 1 >= argc) {
                std::cerr
                    << "Missing page replacement policy"
                    << std::endl;
                return 1;
            }

            policy = argv[++command_index];

        } else if (arg == "-v") {
            verbose = true;

        } else if (arg == "-q") {
            quiet = true;

        } else if (arg == "-n") {
            if (command_index + 1 >= argc) {
                std::cerr
                    << "Missing page allocation value"
                    << std::endl;
                return 1;
            }

            std::string frame_arg = argv[++command_index];

            try {
                size_t pos;
                num_frames = std::stoi(frame_arg, &pos);

                if (pos != frame_arg.length() || num_frames <= 0) {
                    std::cerr
                        << "Invalid page allocation value"
                        << std::endl;
                    return 1;
                }

            } catch (...) {
                std::cerr
                    << "Invalid page allocation value"
                    << std::endl;
                return 1;
            }

        } else {
            break;
        }

        command_index++;
    }


    // Check whether the policy is valid
    if (policy != "fifo" && policy != "lru" &&
        policy != "clock" && policy != "lfu") {
        std::cerr
            << "Invalid or missing page replacement policy"
            << std::endl;
        return 1;
    }

    // Check whether an executable was provided
    if (command_index >= argc) {
        std::cerr
            << "Missing executable"
            << std::endl;
        return 1;
    }

    // Store the pages currently in memory
    std::vector<Page> pages;

    // Keep track of the clock hand for Clock replacement
    int clock_hand = 0;

    pid_t ch_pid = fork();

    if (ch_pid == -1) {
        perror("fork");
        return 1;
    }

    if (ch_pid == 0) {

        // Tell parent to trace this process
        if (ptrace(static_cast<__ptrace_request>(PTRACE_TRACEME),
                   getpid(), nullptr, nullptr) == -1) {
            perror("PTRACE_TRACEME");
            return 1;
        }

        raise(SIGSTOP); // stop myself so the parent can start tracing

        // Execute the requested program and pass its arguments
        execvp(argv[command_index], &argv[command_index]);

        // If execvp fails, print the error
        perror("execvp failed");
        return 1;

    } else {

        user_regs_struct regs;
        int status;
        int instruction_count = 0;
        int page_faults = 0;

        unsigned long previous_page = 0;
        bool has_previous_page = false;


        // Get the system's virtual memory page size
        long page_size = sysconf(_SC_PAGESIZE);

        if (page_size == -1) {
            perror("sysconf");
            return 1;
        }

        // Determine the number of offset bits needed for the page
        int page_shift = 0;

        while ((1UL << page_shift) < (unsigned long)page_size) {
            page_shift++;
        }

        // Print the system page size and page shift
        if (!quiet) {
            std::cout << "System Page Size: "
                      << page_size
                      << " bytes"
                      << std::endl;

            std::cout
                      << "Page Shift: "
                      << page_shift
                      << std::endl;
        }


        // Wait for the child to stop before starting to trace
        if (waitpid(ch_pid, &status, 0) == -1) {
            perror("waitpid");
            return 1;
        }

        // Enable notification when the child executes a new program
        if (ptrace((__ptrace_request) PTRACE_SETOPTIONS,
                   ch_pid, nullptr, PTRACE_O_TRACEEXEC) == -1) {
            perror("PTRACE_SETOPTIONS");
            return 1;
        }

        // Continue until the child executes the new program
        if (ptrace((__ptrace_request) PTRACE_CONT,
                   ch_pid, nullptr, nullptr) == -1) {
            perror("PTRACE_CONT");
            return 1;
        }

        // Wait for the executable launch event
        if (waitpid(ch_pid, &status, 0) == -1) {
            perror("waitpid");
            return 1;
        }

        // Verify that the child stopped because of the exec event
        if (!WIFSTOPPED(status) ||
            (status >> 16) != PTRACE_EVENT_EXEC) {
            std::cerr
                << "Failed to detect executable launch"
                << std::endl;
            return 1;
        }


        // Start tracing individual instructions
        while(true) {

            // Get information about the current CPU registers
            // regs.rip contains the current instruction address
            if (ptrace((__ptrace_request) PTRACE_GETREGS,
                       ch_pid, nullptr, &regs) == -1) {
                perror("PTRACE_GETREGS");
                break;
            }

            // Calculate the virtual page number using bit shifting
            unsigned long vpn = regs.rip >> page_shift;
            //unsigned long vpn = regs.rip >> getpagesize;

            instruction_count++;

            // Check whether the reference has moved to a new page
            bool page_changed = !has_previous_page || vpn != previous_page;

            previous_page = vpn;
            has_previous_page = true;

            // Run the selected page replacement policy
            bool page_fault = false;

            if (policy == "fifo") {
                page_fault = FIFO(pages, num_frames, vpn, instruction_count);
            } else if (policy == "lru") {
                page_fault = LRU(pages, num_frames, vpn, instruction_count);
            } else if (policy == "clock") {
                page_fault = Clock(pages, num_frames, vpn, instruction_count, clock_hand);
            } else if (policy == "lfu") {
                page_fault = LFU(pages, num_frames, vpn, instruction_count);
            }

            if (page_fault) {
                page_faults++;
            }

            // Print memory tracing output
            if (!quiet && (verbose || page_changed)) {

                std::cout
                    << "[" << std::dec << instruction_count
                    << "/" << page_faults << "] At: "
                    << std::hex << regs.rip;

                // Print the page number only when the reference moves to a new page
                if (page_changed) {
                    std::cout << " Page: " << vpn;
                }

                std::cout << std::endl;
            }

            // Execute exactly one instruction before stopping again
            if (ptrace((__ptrace_request) PTRACE_SINGLESTEP,
                       ch_pid, nullptr, nullptr) == -1) {
                perror("PTRACE_SINGLESTEP");
                break;
            }

            // Wait for the child to finish executing one instruction
            if (waitpid(ch_pid, &status, 0) == -1) {
                perror("waitpid");
                break;
            }

            // Check whether the child has finished executing
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                break;
            }

            // Check whether the child is stopped before continuing
            if (!WIFSTOPPED(status)) {
                break;
            }
        }

        if (!quiet) {
            std::cout
            << "\nTracing complete."
            << std::endl;
        }

        
        
        /*
        double fault_percentage = 0.0;

        if (instruction_count > 0) {
            fault_percentage = 100.0 * page_faults / instruction_count;
        }

        std::cout
            << "Page Allocation: " << num_frames
            << ", RefCount: " << instruction_count
            << ", Page Faults: " << page_faults
            << " (" << std::fixed << std::setprecision(4)
            << fault_percentage << "%)"
            << std::endl;
        */

        // Calculate the percentage of page faults
        double fault_percentage = 0.0;

        if (instruction_count > 0) {
             fault_percentage = 100.0 * page_faults / instruction_count;
        }

        // Print the final simulation summary
        std::cout
            << std::dec
            << "Page Allocation: " << num_frames
            << ", RefCount: " << instruction_count
            << ", Page Faults: " << page_faults
            << " (" << std::fixed << std::setprecision(4)
            << fault_percentage << "%)"
            << std::endl;

    }

    return 0;
}


// Find a page currently in memory
int find_page(std::vector<Page>& pages, unsigned long vpn) {
    for (int i = 0; i < pages.size(); i++) {
        if (pages[i].vpn == vpn) {
            return i;
        }
    }

    return -1;
}


// First In First Out page replacement
bool FIFO(std::vector<Page>& pages, int num_frames,
          unsigned long vpn, int ref_count) {

    // Check whether the page is already in memory
    if (find_page(pages, vpn) != -1) {
        return false;
    }

    // A page fault occurred
    Page new_page = {vpn, ref_count, ref_count, 1, false};

    // Add the page if there is an available frame
    if (pages.size() < num_frames) {
        pages.push_back(new_page);
    } else {

        // Find the page that has been in memory the longest
        int oldest_page = 0;

        for (int i = 1; i < pages.size(); i++) {
            if (pages[i].loaded_at < pages[oldest_page].loaded_at) {
                oldest_page = i;
            }
        }

        pages[oldest_page] = new_page;
    }

    return true;
}


// Least Recently Used page replacement
bool LRU(std::vector<Page>& pages, int num_frames,
         unsigned long vpn, int ref_count) {

    // Check whether the page is already in memory
    int page_index = find_page(pages, vpn);

    if (page_index != -1) {
        pages[page_index].last_used = ref_count;
        return false;
    }

    // A page fault occurred
    Page new_page = {vpn, ref_count, ref_count, 1, false};

    // Add the page if there is an available frame
    if (pages.size() < num_frames) {
        pages.push_back(new_page);
    } else {

        // Find the page that has not been used for the longest time
        int least_recent = 0;

        for (int i = 1; i < pages.size(); i++) {
            if (pages[i].last_used < pages[least_recent].last_used) {
                least_recent = i;
            }
        }

        pages[least_recent] = new_page;
    }

    return true;
}


// Clock page replacement
bool Clock(std::vector<Page>& pages, int num_frames,
           unsigned long vpn, int ref_count, int& hand) {

    // Check whether the page is already in memory
    int page_index = find_page(pages, vpn);

    if (page_index != -1) {
        pages[page_index].referenced = true;
        return false;
    }

    // A page fault occurred
    Page new_page = {vpn, ref_count, ref_count, 1, true};

    // Add the page if there is an available frame
    if (pages.size() < num_frames) {
        pages.push_back(new_page);
    } else {

        // Search for a page with its reference bit set to false
        while (pages[hand].referenced) {
            pages[hand].referenced = false;
            hand = (hand + 1) % num_frames;
        }

        // Replace the page at the current clock hand
        pages[hand] = new_page;

        // Move the clock hand to the next frame
        hand = (hand + 1) % num_frames;
    }

    return true;
}


// Least Frequently Used page replacement
bool LFU(std::vector<Page>& pages, int num_frames,
         unsigned long vpn, int ref_count) {

    // Check whether the page is already in memory
    int page_index = find_page(pages, vpn);

    if (page_index != -1) {
        pages[page_index].frequency++;
        pages[page_index].last_used = ref_count;
        return false;
    }

    // A page fault occurred
    Page new_page = {vpn, ref_count, ref_count, 1, false};

    // Add the page if there is an available frame
    if (pages.size() < num_frames) {
        pages.push_back(new_page);
    } else {

        // Find the page with the lowest frequency
        int least_frequent = 0;

        for (int i = 1; i < pages.size(); i++) {
            if (pages[i].frequency < pages[least_frequent].frequency) {
                least_frequent = i;
            } else if (pages[i].frequency == pages[least_frequent].frequency &&
                       pages[i].last_used < pages[least_frequent].last_used) {
                least_frequent = i;
            }
        }

        pages[least_frequent] = new_page;
    }

    return true;
}


/*
int main(int argc, char* argv[]) {
    pid_t ch_pid = fork();

    if (ch_pid == -1) {
        perror("fork");
        return 1;
    }

    if (ch_pid == 0) {
        // Tell parent to trace this process
        if (ptrace(static_cast<__ptrace_request>(PTRACE_TRACEME), getpid(), nullptr, nullptr) == -1) {
            perror("PTRACE_TRACEME");
            return 1;
        }

        raise(SIGSTOP); // stop myself so the parent can start tracing

        //char *args[] = {(char *) "./short-loop", nullptr};
        //char *args[] = {(char *) "ls", (char *) "-l", nullptr};
        //execvp(args[0], args);

        // If execvp fails, print the error
        perror("execvp failed");
        return 1;

    } else {

        user_regs_struct regs;
        int status;
        int instruction_count = 0;

        // Get the system's virtual memory page size
        long page_size = sysconf(_SC_PAGESIZE);

        if (page_size == -1) {
            perror("sysconf");
            return 1;
        }

        // Determine the number of offset bits needed for the page
        int page_shift = 0;

        while ((1UL << page_shift) < (unsigned long)page_size) {
            page_shift++;
            }

        // Print the system page size and page shift
        std::cout << "System Page Size: "
          << page_size 
          << " bytes" 
          << std::endl;

        std::cout 
          << "Page Shift: "
          << page_shift 
          << std::endl;

        // Wait for the child to stop before starting to trace
        if (waitpid(ch_pid, &status, 0) == -1) {
            perror("waitpid");
            return 1;
        }

        // Enable notification when the child executes a new program
        if (ptrace((__ptrace_request) PTRACE_SETOPTIONS,
                ch_pid, nullptr, PTRACE_O_TRACEEXEC) == -1) {
            perror("PTRACE_SETOPTIONS");
            return 1;
        }

        // Continue until the child executes the new program
        if (ptrace((__ptrace_request) PTRACE_CONT,
                   ch_pid, nullptr, nullptr) == -1) {
            perror("PTRACE_CONT");
            return 1;
        }

        // Wait for the executable launch event
        if (waitpid(ch_pid, &status, 0) == -1) {
            perror("waitpid");
            return 1;
        }

        // Verify that the child stopped because of the exec event
        if (!WIFSTOPPED(status) ||
            (status >> 16) != PTRACE_EVENT_EXEC) {
            std::cerr 
            << "Failed to detect executable launch" 
            << std::endl;
            return 1;
        }

        // Start tracing individual instructions
        while(true) {

            // Get information about the current CPU registers
            // regs.rip contains the current instruction address
            if (ptrace((__ptrace_request) PTRACE_GETREGS,
                       ch_pid, nullptr, &regs) == -1) {
                perror("PTRACE_GETREGS");
                break;
            }
            
            // Calculate the virtual page number using bit shifting
             unsigned long vpn = regs.rip >> page_shift;
            //unsigned long vpn = regs.rip >> getpagesize;

            // Print the virtual address, calculation, and page number
            std::cout
                << "Virtual Address: 0x" << std::hex << regs.rip
                << " | Calculation: 0x" << regs.rip
                << " >> " << std::dec << page_shift
                << " = " << vpn
                << " | VPN: " << vpn
                << " | Page Size: " << page_size << " bytes"
                << std::endl;

            // Print the current instruction address in hexadecimal
            //std::cout << "RIP: " << std::hex << regs.rip << std::endl;

            instruction_count++;

            // Execute exactly one instruction before stopping again
            if (ptrace((__ptrace_request) PTRACE_SINGLESTEP,
                       ch_pid, nullptr, nullptr) == -1) {
                perror("PTRACE_SINGLESTEP");
                break;
            }

            // Wait for the child to finish executing one instruction
            if (waitpid(ch_pid, &status, 0) == -1) {
                perror("waitpid");
                break;
            }

            // Check whether the child has finished executing
            if (WIFEXITED(status) || WIFSIGNALED(status)) {
                break;
            }

            // Check whether the child is stopped before continuing
            if (!WIFSTOPPED(status)) {
                break;
            }
        }

        std::cout 
        << "\nTracing complete." 
        << std::endl;

        std::cout 
        << "Instructions traced: "         
        << std::dec << instruction_count << std::endl;
    }

    return 0;
}

*/

        /*
        // Wait for the child to stop before starting to trace its system calls
        wait(nullptr);
        perror("After first wait in parent");
        ptrace((__ptrace_request) PTRACE_SETOPTIONS, ch_pid, nullptr, PTRACE_O_TRACESYSGOOD);
        perror("After PTRACE_SETOPTIONS");
        
        // Start tracing at the (first) system call of the child process
        //_ptrace_request) PTRACE_SYSCALL, ch_pid, nullptr, nullptr);
        ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);
        perror("After PTRACE_SYSCALL");
        
        int instruction_count = 0;

        while(true) {
            
            pid_t who = wait(nullptr);
            if (errno)
                perror("After parent wait in loop");
            
            if (who == -1 || errno) break;
            // Get information about the current system call
            //ptrace((__ptrace_request) PTRACE_GET_SYSCALL_INFO, ch_pid, sizeof(sc_info), &sc_info);
            ptrace((__ptrace_request) PTRACE_GETREGS, ch_pid, nullptr, &regs);
            

            if (errno)
                perror("After GET_SYSCALL_INFO");
            
           
                switch(sc_info.op) {
        
                case PTRACE_SYSCALL_INFO_ENTRY:
                // This point is reached when the child is about to start a system call
                std::printf("System call ID:%lld ", sc_info.entry.nr);
                break;
                
                case PTRACE_SYSCALL_INFO_EXIT:
                // This point is reached when the child has completed the system call
                    if (!sc_info.exit.is_error)
                        std::printf("==> %llx\n", sc_info.exit.rval);
                
                    else
                        std::printf("==> ERROR\n");
                        break;
             
                case PTRACE_SYSCALL_INFO_NONE:                   
                std::printf("None of options???\n");                    
                        break;
                
                default:
                std::printf("Unknown action ?????\n");
            }
            
              
            //regs.rip: The instruction address.
            //std::cout << std::hex << regs.rip << std::endl;
            //std::cout << std::dec << instruction_count << std::endl;
            std::cout << "RIP: " << std::hex << regs.rip << std::endl;  
            instruction_count++;

            // Continue tracing to the next system call of the child process
            //ptrace((__ptrace_request) PTRACE_SYSCALL, ch_pid, nullptr, nullptr);
            ptrace((__ptrace_request) PTRACE_SINGLESTEP, ch_pid, nullptr, nullptr);
        }
        std::cout << "From Parent" << std::endl;
        */
  
