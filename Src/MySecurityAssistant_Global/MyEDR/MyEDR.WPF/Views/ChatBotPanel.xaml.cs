using MyEDR.WPF.ViewModels;
using System.Collections.ObjectModel;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Collections.Specialized;



namespace MyEDR.WPF.Views
{
    public partial class ChatBotPanel : UserControl
    {
        public ChatBotPanel()
        {
            InitializeComponent();

            // Quand un message est ajouté, scroller automatiquement vers le bas
            Loaded += (s, e) =>
            {
                if (DataContext is ChatBotViewModel vm)
                {
                    vm.Messages.CollectionChanged += (_, args) =>
                    {
                        if (args.Action == NotifyCollectionChangedAction.Add)
                        {
                            Scroll?.ScrollToBottom();
                        }
                    };
                }
            };
        }
    }
}
