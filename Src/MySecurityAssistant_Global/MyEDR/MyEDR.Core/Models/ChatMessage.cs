using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace MyEDR.Core.Models
{
    public class ChatMessage
    {
        public string Role { get; set; }      // "user" ou "assistant"
        public string Content { get; set; }   // le texte du message
        public DateTime Timestamp { get; set; } = DateTime.Now;

        // Propriété utile pour le binding XAML (alignement gauche/droite)
        public bool IsUser => Role == "user";
        public bool IsBot => Role == "assistant";
    }
}
